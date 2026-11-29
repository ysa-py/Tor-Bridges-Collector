//! Tor Bridge Intelligence Engine v4: real multi-stage probing, strict 5-state
//! quarantine, local dynamic AI/ML scoring, session cycling and backtesting.
//!
//! Usage:
//!   bridge_engine full-pipeline --bridge-dir bridge --data-dir data \
//!       --live-probe-limit 400 --workers 8 --time-budget-secs 5400 --require-tor
//!   bridge_engine canary-check --live-probe-limit 1
//!   bridge_engine backtest-replay
//!   bridge_engine cycle-simulation
//!
//! With `--live-probe-limit 0` (default) no network probing happens and NO bridge
//! state changes: offline runs only re-score and re-publish what live evidence
//! already established. History counters are never turned into "proof".

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{TimeDelta, Utc};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use torshield_ir_ultra::live_verification::{
    apply_live_proofs, collect_live_proofs, load_universe_with_report, merge_canaries,
    publish_verified, select_probe_candidates,
};
use torshield_ir_ultra::output_audit::audit_published_outputs;
use torshield_ir_ultra::real_tor_probe::{
    probe_bridge_with_tor, run_direct_tor_canary, DirectTorCanary, TorProbeConfig,
};
use torshield_ir_ultra::session_cycling_engine::run_deterministic_session_cycling_simulation;
use torshield_ir_ultra::strict_ml_quarantine_engine::{
    detect_local_tor_and_pt_version, resolve_probe_auth_token, run_deterministic_backtest_replay,
    run_live_canary_control_probes, select_diverse_healthy_bridges, summarize_vantage_reachability,
    AdaptiveConcurrencyGovernor, CanaryHealthReport, StrictQuarantineEngine,
    DEFAULT_MIN_INDEPENDENT_PROBE_SPACING_SECS, MAX_VERIFICATION_AGE_SECS,
};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "bridge_engine",
    version = "4.1.0",
    about = "Tor Bridge Intelligence Engine: real Tor probing, strict quarantine, local AI/ML, session cycling"
)]
struct Cli {
    /// Directory containing bridge_history.json (input) and verified_* outputs
    #[arg(long, global = true, default_value = "bridge")]
    bridge_dir: PathBuf,

    /// Directory for persisted state, ML weights, audit logs and reports
    #[arg(long, global = true, default_value = "data")]
    data_dir: PathBuf,

    /// Scratch directory for per-probe Tor data directories
    #[arg(long, global = true, default_value = "/tmp/tbe-probe")]
    work_dir: PathBuf,

    /// Maximum concurrent real Tor clients (adaptive governor lowers it under pressure)
    #[arg(long, global = true, default_value_t = 8)]
    workers: usize,

    /// Transport-level timeout for TCP canary probes (ms)
    #[arg(long, global = true, default_value_t = 3500)]
    timeout_ms: u64,

    /// Tor bootstrap hard timeout (s)
    #[arg(long, global = true, default_value_t = 90)]
    bootstrap_timeout_secs: u64,

    /// Abort a bootstrap that makes no progress for this long (s)
    #[arg(long, global = true, default_value_t = 35)]
    stall_timeout_secs: u64,

    /// Number of live bridges to probe with real Tor this run (0 = offline, no state change)
    #[arg(long, global = true, default_value_t = 0)]
    live_probe_limit: usize,

    /// Stop launching new probes after this many seconds (0 = unlimited)
    #[arg(long, global = true, default_value_t = 0)]
    time_budget_secs: u64,

    /// A bridge is publishable only if live-verified within this many hours
    #[arg(long, global = true, default_value_t = MAX_VERIFICATION_AGE_SECS / 3600)]
    max_verification_age_hours: i64,

    /// Max published bridges per transport file
    #[arg(long, global = true, default_value_t = 150)]
    per_transport_limit: usize,

    /// Two probes of one bridge count as independent evidence (toward
    /// promotion / demotion progress) only if at least this many seconds apart
    #[arg(long, global = true, default_value_t = DEFAULT_MIN_INDEPENDENT_PROBE_SPACING_SECS)]
    min_probe_spacing_secs: i64,

    /// Fail (non-zero exit) when live probing was requested but Tor is unusable
    #[arg(long, global = true, default_value_t = false)]
    require_tor: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
enum Commands {
    /// Run known-good (direct Tor + TCP) and known-bad (RFC 5737) control probes
    CanaryCheck,
    /// Real probing, strict quarantine update, publishing, simulations and backtest
    FullPipeline,
    /// Deterministic multi-epoch backtest replay & calibration verification
    BacktestReplay,
    /// Live session disconnect -> reconnect failover simulation (scratch state only)
    CycleSimulation,
    /// Audit the published bridge/ snapshot (consistency, freshness, quarantine); exit 1 on errors
    AuditOutputs,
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

/// A throw-away engine for simulations: never persisted into production state
/// and never allowed to train the production ML model.
fn scratch_simulation_engine(work_dir: &Path) -> StrictQuarantineEngine {
    let dir = work_dir.join(format!("sim-scratch-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::create_dir_all(&dir);
    let mut eng = StrictQuarantineEngine::load_or_init(
        &dir.join("state.json"),
        &dir.join("audit.jsonl"),
        &dir.join("ml.json"),
    );
    eng.allow_simulated_evidence = true;
    eng
}

/// Combines the TCP control probes and the mandatory direct-Tor known-good
/// control into one canary verdict.
///
/// Live Tor proofs rest on an authenticated Tor handshake that a TCP-accepting
/// middlebox cannot forge, so the direct-Tor control is the authority for
/// them. A lying TCP control (e.g. a sandbox that accepts connects to
/// RFC 5737 space) only means transport-only evidence is untrustworthy, which
/// the pipeline never uses for promotion or demotion anyway.
fn combine_canary(tcp: CanaryHealthReport, tor: Option<&DirectTorCanary>) -> CanaryHealthReport {
    let Some(t) = tor else { return tcp };
    let mut c = tcp;
    if t.bootstrapped && t.request_ok {
        if c.known_bad_targets_lied > 0 || !c.runner_network_healthy {
            c.reason = format!(
                "direct_tor_control_ok; tcp_controls_untrusted({})",
                c.reason
            );
        }
        c.runner_network_healthy = true;
        c.quarantine_demotions_frozen = false;
        return c;
    }
    c.runner_network_healthy = false;
    c.quarantine_demotions_frozen = true;
    c.reason = format!("direct_tor_control_failed: {}", t.detail);
    c
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    fs::create_dir_all(&cli.data_dir)?;
    fs::create_dir_all(&cli.work_dir)?;

    let relay_tok = std::env::var("PROBE_RELAY_TOKEN").ok();
    let auth_tok = std::env::var("PROBE_AUTH_TOKEN").ok();
    let resolved_token = resolve_probe_auth_token(relay_tok.as_deref(), auth_tok.as_deref());

    let cmd = cli.command.clone().unwrap_or(Commands::FullPipeline);
    let stage_timeout = Duration::from_millis(cli.timeout_ms);

    let mut cfg = TorProbeConfig::discover(&cli.work_dir);
    if let Some(c) = cfg.as_mut() {
        c.bootstrap_timeout = Duration::from_secs(cli.bootstrap_timeout_secs);
        c.stall_timeout = Duration::from_secs(cli.stall_timeout_secs);
    }

    match cmd {
        Commands::AuditOutputs => {
            let state_path = cli.data_dir.join("strict_quarantine_state.json");
            let report = audit_published_outputs(
                &cli.bridge_dir,
                state_path.is_file().then_some(state_path.as_path()),
                Utc::now(),
                TimeDelta::hours(cli.max_verification_age_hours.max(1)),
            );
            write_json_atomic(
                &cli.data_dir.join("output_audit_report.json"),
                &serde_json::to_value(&report)?,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                anyhow::bail!(
                    "published output audit failed with {} error(s)",
                    report.errors
                );
            }
        }
        Commands::CanaryCheck => {
            let tcp = run_live_canary_control_probes(stage_timeout).await;
            let tor = match (&cfg, cli.live_probe_limit > 0) {
                (Some(c), true) => Some(run_direct_tor_canary(c).await),
                _ => None,
            };
            let canary = combine_canary(tcp, tor.as_ref());
            let out = json!({ "canary": canary, "direct_tor": tor });
            write_json_atomic(&cli.data_dir.join("canary_probe_report.json"), &out)?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::BacktestReplay => {
            let report = run_deterministic_backtest_replay();
            write_json_atomic(
                &cli.data_dir.join("backtest_replay_report.json"),
                &serde_json::to_value(&report)?,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::CycleSimulation => {
            let mut engine = scratch_simulation_engine(&cli.work_dir);
            let sim_report = run_deterministic_session_cycling_simulation(&mut engine);
            write_json_atomic(
                &cli.data_dir.join("session_cycling_report.json"),
                &serde_json::to_value(&sim_report)?,
            )?;
            println!("{}", serde_json::to_string_pretty(&sim_report)?);
        }
        Commands::FullPipeline => {
            let t0 = Instant::now();
            let now = Utc::now();
            let now_iso = now.to_rfc3339();
            let state_path = cli.data_dir.join("strict_quarantine_state.json");
            let audit_path = cli.data_dir.join("strict_quarantine_audit.jsonl");
            let ml_path = cli.data_dir.join("local_ml_model_state.json");
            let mut engine =
                StrictQuarantineEngine::load_or_init(&state_path, &audit_path, &ml_path);
            engine.state.min_independent_probe_spacing_secs = cli.min_probe_spacing_secs.max(0);
            let (universe, universe_report) = load_universe_with_report(&cli.bridge_dir);
            info!(
                "universe: accepted={} rejected={} duplicates_collapsed={}",
                universe_report.accepted,
                universe_report.rejected_total,
                universe_report.duplicates_collapsed
            );

            let live_requested = cli.live_probe_limit > 0;
            let mut live_report = json!({ "requested": live_requested, "ran": false });
            let mut canary_start = CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0);
            let mut direct_start: Option<DirectTorCanary> = None;
            let mut direct_end: Option<DirectTorCanary> = None;
            let mut canary_final = canary_start.clone();
            let governor = AdaptiveConcurrencyGovernor::new(cli.workers, 2, cli.workers.max(4));

            if live_requested {
                match &cfg {
                    None => {
                        let msg = "tor binary not found: live probing skipped, state untouched";
                        warn!("{msg}");
                        live_report = json!({ "requested": true, "ran": false, "reason": msg });
                        if cli.require_tor {
                            anyhow::bail!("--require-tor set but {msg}");
                        }
                    }
                    Some(c) => {
                        let tcp = run_live_canary_control_probes(stage_timeout).await;
                        let d0 = run_direct_tor_canary(c).await;
                        canary_start = combine_canary(tcp, Some(&d0));
                        direct_start = Some(d0);
                        canary_final = canary_start.clone();
                        if !canary_start.runner_network_healthy {
                            let msg = format!(
                                "start canary failed ({}): no probing, state untouched",
                                canary_start.reason
                            );
                            warn!("{msg}");
                            live_report = json!({ "requested": true, "ran": false, "reason": msg });
                            if cli.require_tor {
                                anyhow::bail!("--require-tor set but {msg}");
                            }
                        } else {
                            let cfg_arc = Arc::new(c.clone());
                            let supports = {
                                let c2 = cfg_arc.clone();
                                move |t: &str| c2.supports_transport(t)
                            };
                            let (picked, skipped_unsupported) = select_probe_candidates(
                                &engine,
                                &universe,
                                &supports,
                                now,
                                cli.live_probe_limit,
                            );
                            let mut reason_counts = std::collections::BTreeMap::new();
                            for (_, r) in &picked {
                                *reason_counts.entry(format!("{r:?}")).or_insert(0usize) += 1;
                            }
                            let deadline = (cli.time_budget_secs > 0).then(|| {
                                Instant::now() + Duration::from_secs(cli.time_budget_secs)
                            });
                            info!(
                                "live round: {} candidates (skipped_unsupported={skipped_unsupported})",
                                picked.len()
                            );
                            let prober_cfg = cfg_arc.clone();
                            let (proofs, deadline_hit) = collect_live_proofs(
                                picked.clone(),
                                move |cand| {
                                    let pc = prober_cfg.clone();
                                    async move { probe_bridge_with_tor(&pc, &cand).await }
                                },
                                &governor,
                                deadline,
                            )
                            .await;

                            let d1 = run_direct_tor_canary(c).await;
                            let tcp_end = run_live_canary_control_probes(stage_timeout).await;
                            let canary_end = combine_canary(tcp_end, Some(&d1));
                            direct_end = Some(d1);
                            canary_final = merge_canaries(&canary_start, &canary_end);
                            let apply = apply_live_proofs(&mut engine, &proofs, &canary_final, now);
                            let supported_transports: Vec<&str> =
                                ["vanilla", "obfs4", "snowflake", "webtunnel"]
                                    .into_iter()
                                    .filter(|t| c.supports_transport(t))
                                    .collect();
                            live_report = json!({
                                "requested": true,
                                "ran": true,
                                "candidates_selected": picked.len(),
                                "selection_reasons": reason_counts,
                                "skipped_unsupported_transport": skipped_unsupported,
                                "deadline_hit": deadline_hit,
                                "apply": apply,
                                "final_worker_limit": governor.current_concurrency_limit(),
                                "tor_version": c.tor_version,
                                "supported_transports": supported_transports,
                            });
                        }
                    }
                }
            }
            write_json_atomic(
                &cli.data_dir.join("canary_probe_report.json"),
                &json!({
                    "start": canary_start,
                    "final": canary_final,
                    "direct_tor_start": direct_start,
                    "direct_tor_end": direct_end,
                }),
            )?;

            let live_ran = live_report["ran"].as_bool().unwrap_or(false);
            // The 4h SLA demotion mutates state and appends to the audit log, so
            // it only runs in rounds that actually performed live probing;
            // offline rounds stay read-only (no phantom demotions, no audit
            // entries for state that is never persisted).
            let sla_demoted_ids = if live_ran {
                engine.enforce_four_hour_reprobe_sla(now, 4)
            } else {
                Vec::new()
            };
            let due_reprobe_batch = engine.select_four_hour_reprobe_due_batch(now, 120);
            let tor_runtime_version = detect_local_tor_and_pt_version();
            // Simulations run on scratch engines only (never on production state).
            let mut sim_engine = scratch_simulation_engine(&cli.work_dir);
            let cycle_report = run_deterministic_session_cycling_simulation(&mut sim_engine);
            let backtest_report = run_deterministic_backtest_replay();
            // Offline runs must not rewrite state (avoids push conflicts and lost
            // updates with concurrent workflows); persist only real changes.
            if live_ran || engine.migrated_legacy_state {
                engine.save_all()?;
            }

            write_json_atomic(
                &cli.data_dir.join("session_cycling_report.json"),
                &serde_json::to_value(&cycle_report)?,
            )?;
            write_json_atomic(
                &cli.data_dir.join("backtest_replay_report.json"),
                &serde_json::to_value(&backtest_report)?,
            )?;

            let max_age = TimeDelta::hours(cli.max_verification_age_hours.max(1));
            let published = publish_verified(
                &engine,
                &cli.bridge_dir,
                now,
                max_age,
                cli.per_transport_limit,
            )?;

            let audit_state_path = cli.data_dir.join("strict_quarantine_state.json");
            let output_audit = audit_published_outputs(
                &cli.bridge_dir,
                audit_state_path
                    .is_file()
                    .then_some(audit_state_path.as_path()),
                now,
                max_age,
            );
            let mut state_counts = std::collections::BTreeMap::new();
            for rec in engine.state.bridges.values() {
                *state_counts
                    .entry(rec.state.as_str().to_string())
                    .or_insert(0usize) += 1;
            }
            let active_pool = engine.active_admissible_bridges();
            let fresh_pool = engine.active_admissible_fresh(now, max_age);
            let diverse_top = select_diverse_healthy_bridges(&fresh_pool, 2, 6, 150);
            let vantage_breakdown = summarize_vantage_reachability(&engine, 0, now);

            let summary = json!({
                "engine_version": "4.1.0",
                "tor_runtime_version": tor_runtime_version,
                "generated_at": now_iso,
                "four_hour_sla_demoted_count": sla_demoted_ids.len(),
                "four_hour_reprobe_due_count": due_reprobe_batch.len(),
                "elapsed_ms": t0.elapsed().as_millis(),
                "auth_token_configured": resolved_token.is_some(),
                "evidence_policy": "only live Tor end-to-end proofs may promote; history/simulated evidence is inert in production",
                "universe_size": universe.len(),
                "universe_report": universe_report,
                "output_audit": &output_audit,
                "min_probe_spacing_secs": engine.state.min_independent_probe_spacing_secs,
                "live_round": live_report,
                "total_tracked_bridges": engine.state.bridges.len(),
                "state_distribution": state_counts,
                "active_state_count": active_pool.len(),
                "active_fresh_verified_count": fresh_pool.len(),
                "published_total": published.get("total").cloned().unwrap_or(Value::Null),
                "published_counts": published.get("counts").cloned().unwrap_or(Value::Null),
                "diverse_selected_count": diverse_top.len(),
                "vantage_reachability": vantage_breakdown,
                "vantage_note": "runner (datacenter) reachability only; not evidence of reachability from censored ISPs",
                "ml_model": {
                    "training_steps": engine.ml_model.training_steps,
                    "rolling_brier_score": engine.ml_model.rolling_brier_score,
                    "weights_dim": engine.ml_model.weights.len()
                },
                "session_cycling_simulation": {
                    "active_phase": cycle_report.active_phase,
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
                "bridge_engine complete | fresh_verified={} active_state={} restricted={}",
                fresh_pool.len(),
                active_pool.len(),
                engine
                    .state
                    .bridges
                    .values()
                    .filter(|b| b.state.is_restricted())
                    .count()
            );
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if !output_audit.ok {
                anyhow::bail!(
                    "published output audit failed ({} error(s)); see data/bridge_engine_summary.json",
                    output_audit.errors
                );
            }
        }
    }

    Ok(())
}
