# Bridge Engine v4.1 — microscopic audit, fixes and additions

Scope: `src/{strict_ml_quarantine_engine,live_verification,real_tor_probe,session_cycling_engine}.rs`,
`src/bin/bridge_engine.rs`, `.github/workflows/bridge-live-verification.yml` and the published `bridge/` snapshot.
Every finding below was reproduced against the repository's real data/code; nothing is inferred.

## 1. Findings and how they are eliminated

| ID | Finding (evidence) | Fix |
|----|--------------------|-----|
| A1 | **Probation bypass by correlated probes.** `consecutive_clean_probes` was incremented on *every* passing probe with no time spacing. `data/strict_quarantine_state.json` held bridges that reached `ACTIVE` after two live probes 10 minutes apart (`recent_probes` 20:55:09 and 21:05:05). Two manual dispatches (or one retry storm) skipped the probation window. | `last_independent_probe_at` + `min_independent_probe_spacing_secs` (default 1800 s, `--min-probe-spacing-secs`). A probe counts toward SUSPECT→ACTIVE, PROBATION→ACTIVE and SUSPECT→QUARANTINE progress only if it is ≥ the spacing after the last counted probe. Old state files load with safe defaults (`#[serde(default)]`). |
| A2 | **Correlated failures leaked through other counters.** Rolling outcome mask, anomaly series, CUSUM and `deception_strikes` were fed by every probe, so one transient blip (3 failures in 2 minutes) could still quarantine a healthy bridge. | The same independence gate now feeds those counters. The Exit Gate itself is unchanged: a fresh full live pass is still mandatory and time alone still releases nothing. |
| A3 | **No structural validation of candidate lines.** Private/reserved addresses for directly-dialled transports, obfs4 without `cert=`, malformed `iat-mode`, `http://` WebTunnel URLs, unbracketed IPv6 and duplicate parameters all reached real Tor probes. | New `bridge_validation` module (format, address, port, fingerprint, obfs4 cert/iat-mode, https `url=`). Reserved-range rejection is applied **only** to `vanilla`/`obfs4`: Snowflake/WebTunnel/meek legitimately carry placeholder/CDN addresses (`192.0.2.x`, `2001:db8::`). Unknown transports are rejected, never defaulted. |
| A4 | **Duplicate probing.** WebTunnel bridges are listed once per Cloudflare edge IP with identical fingerprint + URL. On the real `bridge_history.json` (4757 records) **581 records (12 %) were duplicates** consuming Tor probes and publish slots. | Canonical identity (`ParsedBridge::canonical_key`): spelling/case/prefix/param-order insensitive; CDN-fronted transports key on fingerprint + normalised URL, direct transports on transport+host+port+fingerprint+cert (distinct ports/address families are never merged). |
| A5 | **Known-damaged Snowflake fingerprints.** 16 history records carried the two official Snowflake fingerprints with one hex digit dropped (39 digits). Tor rejects such lines, so those bridges could never be verified. | `heal_known_damaged_fingerprint`: an exact two-entry table (damaged → official), snowflake lines only. Any other malformed fingerprint is rejected, not guessed. |
| A6 | **WebTunnel/Snowflake clients were never provisioned in the workflow.** ~850 WebTunnel candidates (≈ 20 % of the universe) were permanently "unsupported on runner". | Workflow builds `webtunnel-client` and (if absent) `snowflake-client` from official Tor Project sources with Go (weekly cache), exports `WEBTUNNEL_BIN`/`SNOWFLAKE_BIN` only when the file exists. Build failure degrades to an explicit warning. Verified in a sandbox: webtunnel v0.0.7 and snowflake v2.15.4 build (snowflake needs Go ≥ 1.26 → Go's toolchain auto-switch downloads it). |
| A7 | **Published snapshot was never independently validated.** The screenshots in the request showed WebTunnel lines inside `verified_vanilla/obfs4/snowflake/meek_lite.txt`; HEAD is currently consistent, but nothing prevented a recurrence. | `output_audit` re-reads `bridge/verified_*` and checks JSON↔TXT equality per transport, `verified_all` = union, counts/total, valid lines, unique identities, ACTIVE-only, fresh (≤ max age, not in the future), last probe = fully verified `live_tor`, and no SUSPECT/QUARANTINE/PROBATION/COOLDOWN_BANNED line (when the state file is available). `bridge_engine audit-outputs` exits 1 on any error; `full-pipeline` also fails closed and the workflow audits again before committing. |
| A8 | **Operational (not fixable in code).** At review time the `Bridge Live Verification` workflow had **0 runs** (`actions/workflows/…/runs` → `total_count: 0`). The published ACTIVE set was last live-verified ~9 h earlier with a 12 h freshness limit, so the verified lists will become empty unless the workflow runs. | After merging, run the workflow once via *Run workflow*; then the 4-hourly cron keeps it fresh. |

## 2. Added capabilities (all local, no external AI/API)

* Independent-evidence gate (A1/A2) — protects hysteresis and the Exit Gate against correlated sampling.
* Validation Engine + canonical identity + known-damage healing (A3–A5) with a machine-readable `universe_report` in `data/bridge_engine_summary.json` (`rejected_by_reason`, `duplicates_collapsed`, `healed_known_damage`).
* Output auditor + `audit-outputs` subcommand + fail-closed workflow gate (A7).
* Go-built WebTunnel/Snowflake clients with weekly cache (A6).

## 3. Verification actually performed (sandbox, Rust 1.90)

* `cargo fmt --all -- --check` → clean.
* `cargo clippy --locked --workspace --all-targets -- -D warnings` → 0 warnings.
* `cargo test --locked --no-fail-fast --workspace` → 102 test targets, **2093 passed, 0 failed, 0 ignored**.
* New tests: 13 `bridge_validation` unit tests, 6 `output_audit` unit tests, 5 integration tests (spacing, correlated failures, legacy state, universe, publish→audit round-trip) + the 2-entry damage-table assertions.
* Real end-to-end: Tor 0.4.9.11 + obfs4proxy + Go-built webtunnel/snowflake clients, `bridge_engine full-pipeline --live-probe-limit 12`: 12 real Tor probes (live_tor), 9 fully verified (bootstrap 100 % + real SOCKS requests), supported transports `vanilla, obfs4, snowflake, webtunnel`, output audit OK. Tampering with a per-transport file made `audit-outputs` exit 1 with `wrong_transport_in_file` / `extra_in_txt`.
* Real data: 4757 history records → 4170 accepted, 581 duplicates collapsed, 6 rejected (3 unbracketed IPv6, 3 `http://` WebTunnel URLs); damaged fingerprints healed.

### Existing tests changed (not weakened)

Six tests encoded the loophole itself ("second consecutive pass 5–10 minutes later promotes to ACTIVE", failures 1 minute apart quarantine). They now space probes beyond the window; one test additionally asserts that a probe 10 minutes later does **not** promote. The deterministic session-cycling simulation (scratch engine, time-compressed by design) sets spacing to 0.

## 4. Known limitations

* Runner vantage ≠ Iran/ISP vantage; a pass proves the bridge works from a GitHub datacenter only.
* Healing is intentionally slower for back-to-back probes: with the 4-hourly cron nothing changes (probes are ≥ 4 h apart); manual re-dispatches within 30 min no longer count twice.
* `http://` WebTunnel URLs are rejected conservatively (3 records); Go clients are installed with `@latest` (weekly cache), not pinned.
* The GitHub workflow itself was **not** executed from here (it pushes to `main`); the same binary and steps were exercised locally.
