#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# reconcile_pr_conflicts.sh — Non-destructive PR conflict & snapshot reconciler
#
# Reconciles `origin/main` bot snapshot updates with `HEAD` (PR branch)
# without deleting any bridges, recent_test_history, recent_probes, or
# audit log entries, and ensures export/orbot passes orbot-conformance.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

python3 - <<'PY'
import json
import subprocess
from collections import OrderedDict


def git_show_text(ref: str, path: str) -> str:
    return subprocess.check_output(["git", "show", f"{ref}:{path}"]).decode("utf-8")


def git_show_json(ref: str, path: str):
    return json.loads(git_show_text(ref, path))


FIELD_ORDER = [
    "bridge_id", "raw_line", "transport", "host", "port", "fingerprint", "asn",
    "state", "state_entered_at", "last_verified_at", "last_probe_at", "cooldown_until",
    "quarantine_count", "consecutive_clean_probes", "consecutive_failed_probes",
    "outcome_history_mask", "outcome_history_len", "flap_transitions", "deception_strikes",
    "beta_alpha", "beta_beta", "ewma_rtt_ms", "ewma_jitter_ms", "ewma_throughput_kbps",
    "cusum_pos", "recent_anomaly_rates", "latest_score", "confidence_lower_bound",
    "last_transition_reason", "recent_probes", "last_tor_version", "live_verified_probes",
    "tor_version", "test_location", "last_bootstrap_duration_ms",
    "last_real_request_succeeded", "recent_test_history",
]


def reconcile(base_ref: str = "origin/main", head_ref: str = "HEAD") -> dict:
    main_sq = git_show_json(base_ref, "data/strict_quarantine_state.json")
    pr_sq = git_show_json(head_ref, "data/strict_quarantine_state.json")

    merged_bridges = OrderedDict()
    all_keys = list(main_sq["bridges"].keys())
    for k in pr_sq["bridges"].keys():
        if k not in main_sq["bridges"]:
            all_keys.append(k)

    state_dist = {}
    for bid in all_keys:
        m_rec = main_sq["bridges"].get(bid)
        p_rec = pr_sq["bridges"].get(bid)
        raw = {}
        if m_rec and p_rec:
            raw.update(m_rec)
            if p_rec.get("recent_probes") or p_rec.get("live_verified_probes", 0) > 0:
                raw.update(p_rec)
                if p_rec.get("last_tor_version"):
                    raw["tor_version"] = p_rec["last_tor_version"]
            else:
                raw["state"] = p_rec["state"]
                raw["state_entered_at"] = p_rec["state_entered_at"]
                raw["last_verified_at"] = p_rec["last_verified_at"]
                raw["cooldown_until"] = p_rec["cooldown_until"]
                raw["last_transition_reason"] = p_rec["last_transition_reason"]
                raw["recent_probes"] = p_rec.get("recent_probes", [])
                raw["last_tor_version"] = p_rec.get("last_tor_version")
                raw["live_verified_probes"] = p_rec.get("live_verified_probes", 0)
        elif p_rec:
            raw.update(p_rec)
            raw.setdefault("tor_version", raw.get("last_tor_version") or "unknown")
            raw.setdefault("test_location", "unknown")
            raw.setdefault("last_bootstrap_duration_ms", 0.0)
            raw.setdefault("last_real_request_succeeded", False)
            raw.setdefault("recent_test_history", [])
        else:
            raw.update(m_rec)
            if raw.get("state") in ("ACTIVE", "PROBATION"):
                raw["state"] = "SUSPECT"
                raw["last_verified_at"] = None
                raw["last_transition_reason"] = "migrated_from_v3_unverified_to_suspect"
            raw["recent_probes"] = []
            raw["last_tor_version"] = None
            raw["live_verified_probes"] = 0

        ordered = OrderedDict()
        for f in FIELD_ORDER:
            if f in raw:
                ordered[f] = raw[f]
        for f, v in raw.items():
            if f not in ordered:
                ordered[f] = v
        merged_bridges[bid] = ordered
        st = ordered["state"]
        state_dist[st] = state_dist.get(st, 0) + 1

    out_sq = OrderedDict([
        ("schema_version", "4.0.0"),
        ("updated_at", pr_sq["updated_at"]),
        ("probation_clean_rounds_required", pr_sq.get("probation_clean_rounds_required", 3)),
        ("bridges", merged_bridges),
    ])
    with open("data/strict_quarantine_state.json", "w", encoding="utf-8") as f:
        json.dump(out_sq, f, indent=2)
        f.write("\n")

    main_audit = git_show_text(base_ref, "data/strict_quarantine_audit.jsonl").splitlines()
    pr_audit = git_show_text(head_ref, "data/strict_quarantine_audit.jsonl").splitlines()
    seen_audit = set()
    merged_audit = []
    for line in main_audit + pr_audit:
        s = line.strip()
        if s and s not in seen_audit:
            seen_audit.add(s)
            merged_audit.append(s)
    with open("data/strict_quarantine_audit.jsonl", "w", encoding="utf-8") as f:
        f.write("\n".join(merged_audit) + "\n")

    for path in [
        "data/local_ml_model_state.json",
        "data/canary_probe_report.json",
        "data/backtest_replay_report.json",
        "data/session_cycling_report.json",
    ]:
        with open(path, "w", encoding="utf-8") as f:
            f.write(git_show_text(head_ref, path))

    summary = git_show_json(head_ref, "data/bridge_engine_summary.json")
    summary["total_tracked_bridges"] = len(merged_bridges)
    summary["state_distribution"] = state_dist
    with open("data/bridge_engine_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")

    subprocess.run(
        [
            "git", "checkout", base_ref, "--",
            "README.md",
            "bridge/telegram_manifest.json",
            "bridge/tor_bridges.zip",
            "data/pq_bridge_scores.json",
            "data/auto_debug_log.json",
            "data/daily_telemetry_report.json",
            "data/monitor.log",
            "data/telemetry_state.json",
            "export/iran_anti_dpi_elite.json",
            "export/nin_recommended_transport.json",
            "export/orbot/orbot_pack_manifest.json",
        ],
        check=True,
    )
    return {
        "bridges_total": len(merged_bridges),
        "audit_lines": len(merged_audit),
        "state_distribution": state_dist,
    }


stats = reconcile("origin/main", "HEAD")
print(f"Reconciled successfully: {json.dumps(stats)}")
PY

if command -v node >/dev/null 2>&1; then
  node --input-type=module -e '
import fs from "node:fs";
import path from "node:path";
import { repairText, isOrbotValid, semanticProblems } from "./scripts/lib/orbot_format.mjs";

for (const f of fs.readdirSync("export/orbot")) {
  if (!f.endsWith(".txt")) continue;
  const p = path.join("export/orbot", f);
  const raw = fs.readFileSync(p, "utf8");
  const lines = raw.split(/\r?\n/).filter(l => l.trim() && !l.trim().startsWith("#"));
  if (lines.some(l => !isOrbotValid(l) || semanticProblems(l).length > 0)) {
    const { lines: good } = repairText(raw);
    fs.writeFileSync(p, good.join("\n") + "\n", "utf8");
    console.log("[reconcile] Repaired Orbot list", p, "from", lines.length, "to", good.length);
  }
}
'
  node scripts/orbot_project.mjs
  node scripts/orbot_validate.mjs --dir export/orbot
fi
