# AegisTor — Audit findings, root-cause fixes & traceability

Base: `main` @ `b3ef8fc`, branch `feat/aegistor`. Evidence labels:
VERIFIED (real local gate/test), SIMULATED (hermetic fixture), UNVERIFIED,
BLOCKED, NOT RUN, HARDWARE-PENDING. A bridge is VERIFIED only with Stage-4
data-transfer evidence; nothing below upgrades a weaker check.

## Root-cause bugs found in audit and fixed

1. **Misclassified verified bridges** — `verified_snowflake.txt` /
   `verified_meek_lite.txt` contained webtunnel lines; per-transport counts
   summed above `verified_all`. Root cause: `publish_verified` grouped by the
   stored record's `transport` field, which can disagree with the line.
   Fix (`src/live_verification.rs`): transport is derived by parsing the line
   itself (`line_transport`); invalid lines are skipped, counted as
   `skipped_invalid`, and never published as verified. Regression tests:
   `transport_comes_from_line_not_filename`, `invalid_line_is_never_published`.
2. **QR chunk corruption on non-ASCII** — chunk boundaries were adjusted
   outward on both sides, duplicating bytes. Fix: char-boundary chunking with
   no overlap/gap; regression test `qr_chunks_non_ascii_exact`.
3. **Untrusted filename/label transport + placeholder data in `bridge/`**
   (documentation IPs, truncated fingerprints, synthetic snowflake lines,
   typo file `snowflak_ipv4_ipv6_all.txt` that is part of the publication
   contract). Not rewritten in `bridge/` (bot-owned); instead AegisTor's
   parser never trusts filename transport, rejects reserved direct endpoints,
   heals wrappers without inventing material, and dedupes by normalized line.
   Tests: `filename_transport_is_never_trusted`,
   `reserved_direct_endpoint_rejected_placeholder_allowed`,
   `heals_wrappers_but_never_invents_material`, `list_counts_reconcile`.
4. **No app existed** (no Tauri/frontend/packaging/signing anywhere) — greenfield
   `apps/aegistor` + `crates/aegistor-core`, collector untouched.

Known pre-existing collector gaps (documented in `ARCHITECTURE_GAPS.md`, not
silently claimed fixed): 859 unwrap/expect outside tests, 242 swallowed
results, prebuilt `iran_tester`/`probe_scheduler` binaries without source.
AegisTor core denies unwrap/expect/panic via clippy lints.

## Requirement → code → evidence

| Spec area | Code | Evidence |
|---|---|---|
| Strict parse/heal all PTs + Orbot | `crates/aegistor-core/src/bridge.rs`, `export.rs` | VERIFIED (unit tests, all transports; Orbot delivered=count) |
| 4-stage honest pipeline, deadlines | `pipeline.rs` (`verdict`, `StageDeadlines`, `probe_stats`, `classify_handshake`) | VERIFIED logic; live S2–S4 probing UNVERIFIED on device, S4 HARDWARE-PENDING |
| CI vs on-device Iran vantage | `pipeline::Vantage`, UI labels, docs | VERIFIED (types/labels) |
| Waterfall, fragmentation, TLS profiles, jitter | `antidpi.rs` | VERIFIED planning logic (SIMULATED inputs) |
| DoH/DoT + poisoning heuristic, Happy Eyeballs | `antidpi.rs` | VERIFIED logic; live resolver UNVERIFIED |
| Kill-switch/split-tunnel, handover, failover | `antidpi.rs` | VERIFIED decision logic; OS enforcement HARDWARE-PENDING |
| Sync mirrors, manifest SHA-256, rollback | `sync_bundle.rs` | VERIFIED (tamper tests) |
| Ed25519 signed snapshots/updater metadata | `sync_bundle::verify_ed25519_hex`, `SignedSnapshot` | VERIFIED (RFC 8032 vector); owner pubkey UNVERIFIED |
| Offline bundle + QR chunks | `sync_bundle.rs` | VERIFIED encode/decode; camera scan UNVERIFIED |
| Zeroize, wipe plan, redaction, no telemetry | `security.rs` | VERIFIED (redaction/debug tests) |
| Local AI: LinUCB, Thompson/EWMA, CUSUM, 24h forecast, classifier, explain, adaptive intervals | `ai.rs`, `antidpi::probe_interval_secs` | VERIFIED logic on fixtures (SIMULATED); real ISP learning UNVERIFIED |
| Tauri v2 app, 6 modules, FA/EN, themes, palette, bottom nav | `apps/aegistor` | tsc/build gate (see below); device rendering UNVERIFIED |
| CSP + minimal IPC | `tauri.conf.json`, `capabilities/default.json` | VERIFIED by inspection; runtime UNVERIFIED |
| Android VpnService/FGS/QS-tile/Doze/SOCKS hooks | `apps/aegistor/README.md` architecture | HARDWARE-PENDING |
| CI verify workflow | `.github/workflows/ci-verify.yml` | YAML VERIFIED; first GitHub run UNVERIFIED |
| Release workflow Win/Linux/Android, checksums, SBOM, attestation | `.github/workflows/build-release.yml` | YAML VERIFIED; first runner build UNVERIFIED |
| Dependabot (cargo/npm/go/actions, no auto-merge) | `.github/dependabot.yml` | YAML VERIFIED |
| Hourly bot + `bridge/` preservation | no existing workflow modified; app CI path-filtered | VERIFIED by diff inspection |
| AI autofix (redacted logs, circuit breakers, gated PR) | `.github/workflows/ai-autofix.yml` | strict YAML + `bash -n` VERIFIED locally; first runner cycle UNVERIFIED |
| Cross-model review + capped auto-merge | `.github/workflows/ai-autonomous-review-merge.yml` | strict YAML + `bash -n` VERIFIED; guard logic SIMULATED (cheat diff flagged, clean diff passed); first merge UNVERIFIED |
| Evolution optimizer (jittered, 1 PR) | `.github/workflows/ai-evolution-optimizer.yml` | strict YAML + `bash -n` VERIFIED; first cycle UNVERIFIED |
| Rollback/bisect revert PR | `.github/workflows/ai-rollback-bisect.yml` | strict YAML + `bash -n` VERIFIED; first red-main attribution UNVERIFIED |
| Weekly health + PAT expiry countdown | `.github/workflows/ai-weekly-health-report.yml` | strict YAML + `bash -n` VERIFIED; report logic SIMULATED (90 days to 2027-04-01 at authoring) |
| Release `latest.json`/`android-metadata.json`/`.aegis` pack | `.github/workflows/build-release.yml` publish job | generation logic SIMULATED on fixture assets (unsigned platform omitted from `latest.json`); first release UNVERIFIED |
| Strict workflow gate (dup keys, `bash -n` run blocks) + ai_agent job | `.github/workflows/ci-verify.yml` | VERIFIED locally: 22 workflows + dependabot strict-parse, 292 run blocks `bash -n` |

## Gate results (this branch, local)

Real local results on this branch (rustc/cargo 1.90.0, node v24.22.1):

- `cargo fmt --all -- --check` — PASS (exit 0); src-tauri fmt PASS.
- `cargo clippy --workspace --all-targets -- -D warnings` — PASS (exit 0).
- `cargo test --workspace --locked --no-fail-fast` — **2124 passed, 0 failed**.
  First run exposed 3 environment/fixture failures, root-caused and fixed
  without weakening assertions: wildcard-DNS sandbox resolving `.invalid`
  (agent + drift_advisory premise checks) and TEST-NET fixture IPs in the
  publishing test (now public IPs, since reserved addresses are refused).
- `cargo test -p aegistor-core` — 29 passed, 0 failed.
- Frontend: `npx tsc --noEmit` PASS; `npm run build` PASS (vite, 33 modules).
- YAML: all 17 workflows + dependabot parse (18/18).
- Secret scan of the diff: no keys/tokens found.
- Tauri shell compile: UNVERIFIED locally (no libwebkit2gtk/gdk dev libs on
  the authoring VM; CI installs them). Dependency resolution on rustc 1.90
  VERIFIED after pinning tauri =2.12.7 / tauri-build =2.7.6 (2.13+/2.8+
  require rustc 1.92).
- Go/Zig/ShellCheck/yamllint binaries absent on the authoring VM: NOT RUN
  locally, wired as CI jobs instead.

## AI automation addition (2027-01-02)

- Five new workflows (`ai-autofix`, `ai-autonomous-review-merge`,
  `ai-evolution-optimizer`, `ai-rollback-bisect`,
  `ai-weekly-health-report`) plus `ci-verify`/`build-release` extensions;
  no existing collector workflow modified, hourly fusion and `[skip ci]`
  preserved, no duplicate triggers (self-healing keeps diagnostics;
  autofix adds only the gated PR path).
- Secret audit: new workflows reference only the approved secret names,
  always via `env:`; `ai-rollback-bisect` needs only `GH_PAT_AUTOFIX`
  (deterministic revert, no provider keys). No force-push, no `--admin`.
- Local validation: strict YAML (duplicate-key rejecting) 23/23 files
  (22 workflows + dependabot), `bash -n` on 292 `run:` blocks, redactor /
  anti-cheating guard / release-metadata / weekly-report logic simulated
  on fixtures. GitHub-hosted execution of every new workflow: UNVERIFIED
  until the owner applies `owner-apply-workflows.patch` (now 7 files).
