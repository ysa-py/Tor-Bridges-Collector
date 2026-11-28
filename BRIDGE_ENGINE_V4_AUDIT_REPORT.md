# Tor Bridge Intelligence Engine v4 — Microscopic Audit & Engineering Report

Scope: `src/strict_ml_quarantine_engine.rs`, `src/session_cycling_engine.rs`, `src/bin/bridge_engine.rs`,
`.github/workflows/auto-bridge-fusion.yml`, `data/strict_quarantine_state.json`, `/bridge`.
Everything below was measured on a real run (Tor 0.4.9.11, obfs4proxy, snowflake-client, real bridges
from `bridge/bridge_history.json`) unless stated under **Limitations**.

## 1. Microscopic audit — flaws found and how v4 removes them

| ID | Flaw found in v3.x | Evidence | v4 fix |
|----|--------------------|----------|--------|
| A-01 | **Stage 2 "bootstrap 100 %" was three `TcpStream::connect` calls.** No Tor client was ever started. | `execute_multistage_probe` (`bootstrap_ok = rounds_ok >= 2`) | `real_tor_probe.rs` spawns a real `tor` with the bridge and parses `Bootstrapped N%` from its log. |
| A-02 | **Stage 3 throughput was a formula** (`16384 / mean_rtt`), never measured. | same function | Throughput = bytes actually fetched through Tor's SOCKS port / elapsed time; falls back to the real (small) check payload, never to an invented number. |
| A-03 | **Offline default fabricated "proofs" from history counters** (`build_evidence_from_history_hint`: `bootstrap_percent=100`, `"pt_verified"`), so every previously-reachable bridge became ACTIVE. | Real state: **2728 ACTIVE / 2005 COOLDOWN_BANNED**, all derived from counters | Proofs carry `EvidenceKind`. In production `Simulated` evidence is inert: it cannot create a record, promote, demote or train the model (tests: `production_engine_ignores_simulated_history_evidence_entirely`). |
| A-04 | **Fake quarantine replay**: for new bridges `bridge_engine` invented `prior_t = now-12h`, ingested synthetic failures, then "released" through the gate with a synthetic pass. | `bridge_engine.rs` v3 | Removed. Release needs a fresh live proof taken in the current run. |
| A-05 | **Simulation polluted production state**: `run_deterministic_session_cycling_simulation(&mut engine)` ran on the real engine, injecting `sim-*` bridges and training the real ML weights with fake outcomes, then saved. | `bridge_engine.rs` v3 | Simulations run on a scratch engine in a temp dir; never saved to `data/`. |
| A-06 | **State double-counting**: the fusion workflow calls the engine twice per attempt inside a retry loop and every 6 minutes (`cron */6`), each call re-ingesting the same history. | `auto-bridge-fusion.yml` | Offline runs (`--live-probe-limit 0`) no longer mutate or rewrite state. |
| A-07 | **State-persistence bug**: cache key `strict-quarantine-ml-v3-…-hashFiles(Cargo.lock)` is immutable (actions/cache never overwrites an existing key), so state froze after first save; and the restore step ran *after* checkout and could overwrite fresher git state with a stale copy. | `auto-bridge-fusion.yml` | State is **not** cached; committed files are the single source of truth. Cargo cache kept (content-hash key is correct there). |
| A-08 | **One success = healthy forever**: `ACTIVE` had no freshness bound. | `active_admissible_bridges` | `active_admissible_fresh`: published only if live-verified within 12 h (3× the 4 h cadence). Test: `publishing_requires_fresh_live_verification…`. |
| A-09 | **"Deception" mislabel risk**: a bridge that merely accepted the socket and died at 10 % would be tagged "passed Stage 1, failed later". | observed in first real run | For live proofs `tcp_connected` = completed Tor handshake (≥ 15 %). A 10 %-stuck bridge is a plain failure. |
| A-10 | **Log-line leakage / noise**: first real run stored whole Tor warning lines (timestamps, host fingerprints). | observed | `classify_bootstrap_failure` → stable codes such as `bootstrap_failed_at_10_conn_done`. |
| A-11 | **torrc injection**: a bridge line containing `\n` could inject directives (`ControlPort …`) into a generated torrc. | design review | Control / non-ASCII characters and >1024-byte lines are rejected before any torrc is written (tests incl. `Scenario 6`). |
| A-12 | **Runner/transport outage ⇒ mass quarantine** risk; the TCP "known-bad" control also lies in some sandboxes (this audit's sandbox accepted TCP to RFC 5737 space). | real canary output: "3/3 RFC5737 TEST-NET probes answered TCP" | Direct-Tor known-good control is mandatory and **bracketed** (before and after the batch). Failure ⇒ no probing / demotions frozen. TCP control only invalidates transport-only evidence, which never moves state. Per-transport **blackout guard**: ≥10 live probes with 0 passes ⇒ failures not attributed to bridges. |
| A-13 | **Legacy verdicts untrusted**: v3 state files contain fabricated ACTIVE verdicts. | A-03 | `migrate_legacy_state`: schema < 4 ⇒ ACTIVE/PROBATION → SUSPECT, `last_verified_at` cleared; QUARANTINE/BANNED stay restricted but their meaningless time-lock is cleared so they are probed promptly (release still needs a live pass). |
| A-14 | Unbounded `strict_quarantine_audit.jsonl` growth. | 3.3 MB and growing | Rotated to its newest half above 8 MiB. |
| A-15 | Selection starvation: first real round spent most of the budget re-probing legacy dead bridges while 2728 SUSPECTs (real ACTIVE candidates) waited. | round 1 (`ExitGate:180 / Suspect:20`) | Quotas + value-of-information fill order; SUSPECTs one live pass from ACTIVE are confirmed first. Round 2 promoted 16 bridges. |
| A-16 | Webtunnel cannot be tested (no `webtunnel-client` on runners). | `skipped_unsupported_transport: 682` | Reported honestly as unsupported, never guessed; `WEBTUNNEL_BIN` env var enables it when provided. |

## 2. Architecture (what runs every 4 hours)

`.github/workflows/bridge-live-verification.yml` (`schedule: 17 */4 * * *` + `workflow_dispatch`,
`permissions: contents: write`, own concurrency group, 180 min timeout, step summary, artifact upload):

1. **Collector/Parser** – `load_universe` (fingerprint+endpoint+transport de-dup), `parse_bridge_endpoint`.
2. **Canary (known-good)** – direct Tor bootstrap + real HTTPS fetch, before **and** after the batch.
3. **Selection** – exit-gate eligible (cooldown elapsed) / probation / suspect / unknown / stale-active quotas.
4. **Real prober** – isolated `DataDirectory`, per-bridge torrc, PT client per transport, stall detector
   (no progress 35 s) + hard timeout (90 s); Stage 3 = 3 isolated-circuit HTTPS requests to
   `check.torproject.org` (`IsTor:true` required) + one bulk fetch for throughput.
5. **Adaptive concurrency governor** – bounded `JoinSet`; only *infrastructure* failures lower the limit.
6. **Strict quarantine state machine** – `ACTIVE → SUSPECT → QUARANTINE → PROBATION → ACTIVE`, `COOLDOWN_BANNED`,
   exponential backoff, hysteresis, flap/CUSUM/MAD/deception detectors, append-only audit log.
   Exit gate: cooldown elapsed **and** fresh `LiveTor` full proof ⇒ `PROBATION`; 3 clean live passes ⇒ `ACTIVE`.
7. **Local AI/ML** – Beta-Bernoulli posteriors, EWMA RTT/jitter/throughput, robust MAD z-score, CUSUM, AdaGrad
   logistic model with Platt calibration. 100 % local, no external API; trained only on live evidence.
8. **Per-bridge result record** (`data/strict_quarantine_state.json`, `bridge/verified_bridges.json`): last test time,
   vantage, Tor version, transport, bootstrap time, real-request success, last 12 probe summaries.
9. **Publisher** – `bridge/verified_{obfs4,webtunnel,snowflake,meek_lite,vanilla}.txt`, `verified_all.txt`,
   `verified_bridges.json`; ASN/subnet/fingerprint diversity caps; stale or restricted bridges excluded.
10. **Session cycling** (live client, separate from CI batch scoring): `session_cycling_engine.rs` + deterministic
    simulation on scratch state; CI batch scoring is `live_verification.rs`.
11. **Backtest/replay** – deterministic replay (`precision 1.0, recall 1.0, 0 unhealed escapes, 0 outage false
    quarantines` on the built-in scenario set — a synthetic scenario set, not a field measurement).

Extra capabilities added beyond the brief, and why: evidence provenance (`EvidenceKind`, stops fabricated proofs),
bracketed canary (runner dying mid-run), transport blackout guard (broken PT binary ≠ dead bridges),
freshness expiry (one success ≠ healthy forever), legacy-state migration, torrc-injection guard,
failure-class normalisation (no address leak), value-of-information probe scheduling, audit-log rotation.

## 3. Real execution (this audit)

* Real `tor` direct canary: bootstrapped 100 %, HTTPS `IsTor:true` fetches OK.
* Run 1 (debug build, 40 bridges, 8 workers, 145 s): 6 fully verified, 34 real failures, 2 released from the
  exit gate to PROBATION.
* Run 2 (release, 200 bridges, 12 workers, 409 s): 20 verified, 180 real failures, 3 released to PROBATION.
* Run 3 (release, 150 bridges, 12 workers, 423 s): 86 verified, 64 failures, **16 SUSPECT → ACTIVE**,
  1 gate release; published `bridge/verified_vanilla.txt` = 16 bridges, each with 2 live passes.
* Fake-Tor + real SOCKS5 integration test covers: full pass, stall at 25 %, captive portal (`IsTor:false`),
  explicit Tor failure, missing binary, torrc injection, unsupported transport, canary healthy/unhealthy.

## 4. Limitations (not verified / not claimed)

* **Vantage**: all results are from a datacenter runner. They say nothing about reachability from Iran or any
  filtered ISP; that needs a probe inside that network (the existing `iran-vantage.yml` data is separate).
* **webtunnel** bridges (≈682 of 4482) are skipped on runners without a `webtunnel-client` binary.
* **snowflake** passes show that the client could bootstrap via the broker from the runner; snowflake proxies are
  ephemeral so pass rates fluctuate by nature.
* Zero error is impossible on a live network; v4 minimises false positives/negatives with multi-round proofs,
  hysteresis, bracketed canaries and confidence bounds, but a single run can still mis-classify a flaky bridge.
* The GitHub Actions workflow itself was validated for YAML syntax and by executing the identical engine
  commands locally; it has not yet executed on GitHub's runners (`apt` package availability of
  `snowflake-client` on `ubuntu-24.04` is handled with a non-fatal warning).

## Addendum: merge of v3.3 (`main`) into v4 and follow-up audit

The v4 branch was merged with `main` (which gained the v3.3 ring-buffer / 4h-SLA / SOCKS5 work and
hourly bot commits). Flaws found while reconciling the two lines, and the fix for each:

| ID | Flaw | Fix |
|----|------|-----|
| M-01 | v3.3 `tor_version` on every bridge defaulted to the invented string `Tor 0.4.8.13 (lyrebird/obfs4proxy 0.0.14)` and was never updated from a real probe. | Default is now `unknown`; the field is set only from the version a live probe reports. |
| M-02 | `detect_local_tor_and_pt_version()` fell back to invented version strings when Tor/PT were not installed. | Falls back to `tor: not-installed` / `pt: not-installed`. |
| M-03 | v3.3 `recent_test_history[].real_request_succeeded` was derived from stage flags, so a non-live proof could be recorded as a "real request". | Counted only for `EvidenceKind::LiveTor` with `real_request_ok`, or for simulated evidence on an explicitly-allowed scratch engine. |
| M-04 | `enforce_four_hour_reprobe_sla` mutates state and appends to the audit log, but ran even in offline rounds whose state is never saved (phantom audit entries). | Runs only in rounds that actually probed live. |
| M-05 | `auto-bridge-fusion` (every 6 min, titled "Hourly") and `bridge-live-verification` (every 4h) wrote the same state files and pushed to `main` under different concurrency groups. | Both share the `bridge-state-writer` group; fusion is now hourly. |
| M-06 | The fusion workflow invoked the engine twice per publish attempt. | Single invocation per attempt (after fusion). |
| M-07 | Two v3.3 contract tests relied on `build_evidence_from_history_hint` being accepted by a production engine (the fabricated-proof path v4 removed). | Tests use an explicit scratch engine with `allow_simulated_evidence = true`; production keeps it `false`. Assertions were not weakened. |

Data-file conflicts (`data/*`): the v4 state was kept; the v3 state on `main` was derived from history
counters (see A-03) and is not trustworthy as evidence.

Verification of this merge (real runs in this session): `cargo clippy --workspace --all-targets -- -D warnings`
clean; `cargo test --locked --workspace` 2069 passed / 0 failed; offline `full-pipeline` on a copy of the repo
data left state untouched and published only the 16 bridges with fresh live-Tor evidence.
Not verified here: a live Tor round (Tor/obfs4proxy/snowflake are not installed in this sandbox); that
runs in the `bridge-live-verification` workflow. Runner reachability is not evidence of reachability from Iran.
