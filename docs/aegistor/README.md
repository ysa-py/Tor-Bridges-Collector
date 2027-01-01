# AegisTor — Intelligent Shield for Tor

Compiled cross-platform client (Tauri v2: Rust core + React 19/TypeScript/Tailwind)
consuming the `bridge/` outputs of this repository. **Not a website** — websites are
blocked in Iran; AegisTor ships as native binaries via GitHub Releases.

Targets: Windows x64 (`.msi`, NSIS `-setup.exe`, portable `.exe`), Linux x64
(`.AppImage`, `.deb`), Android arm64-v8a / armeabi-v7a (per-ABI + universal `.apk`, `.aab`).

## Honesty invariant

A bridge is **VERIFIED** only with real Stage-4 evidence: a Tor circuit built through
it with bytes actually transferred. Stage 1 = syntax, Stage 2 = TCP reachability,
Stage 3 = transport/TLS handshake — all labelled "not verified". CI/runner evidence
(GitHub Actions, outside Iran) is never presented as on-device Iran-ISP verification
(MCI, Irancell, Mokhaberat, Shatel, Rightel, …); the vantage is part of every record.

## Architecture

- `crates/aegistor-core` — on-device core, pure logic, unit-tested:
  strict parse/heal/validate for obfs4/webtunnel/snowflake/conjure/meek-lite/vanilla
  (+ Orbot lines; filename transport is never trusted), honest 4-stage pipeline types
  and verdict derivation, bounded stage deadlines (no run-deadline degradation),
  anti-DPI primitives (adaptive waterfall, TLS ClientHello fragmentation planning,
  TLS fingerprint profiles, keep-alive jitter, DoH/DoT config + DNS-poisoning
  heuristic, Happy Eyeballs ordering, RST/RTT/throughput failover, kill-switch /
  split-tunnel policy, network-transition handover), signed sync (manifest SHA-256,
  Ed25519 verify-only snapshots, offline bundle + QR chunking, last-known-good
  rollback), security (zeroize, quick-wipe plan, log redaction; no telemetry), and
  the offline local AI (LinUCB + decayed Thompson/EWMA bandit, CUSUM anomaly
  detection, 24h stability forecast, DPI failure-mode classifier with countermeasures,
  explainable decisions, battery/metered-aware probe intervals). State is far below
  the 5 MB budget; no cloud, no external API.
- `apps/aegistor` — Tauri v2 shell + React UI: Command Center, AI Optimization &
  Predictive Analytics, Network Topology & Node Map, Bridge Explorer & Live Tester,
  Diagnostics & Error Log, Settings & Anti-DPI Profiles. Persian (RTL) / English
  (LTR), dark/light/system themes, collapsible sidebar + Ctrl/Cmd+K palette on
  desktop, bottom navigation on mobile. Strict CSP, minimal capability IPC
  (no shell/fs exposure to the frontend). Offline/preview/no-data states are
  banner-labelled; there are no fake metrics.
- Collector infrastructure is untouched: hourly `github-actions[bot]` bridge fusion
  jobs and `bridge/` outputs keep working; app CI is path-filtered so bot commits
  never trigger it.

## Trigger the first release

1. Merge the AegisTor PR into `main` (owner action; branch protection respected,
   never force-push).
2. Tag and push: `git tag v0.1.0 && git push origin v0.1.0` — or run the
   **AegisTor Build & Release** workflow manually (`workflow_dispatch`, set
   `publish=true` to publish instead of drafting).
3. The workflow builds Windows/Linux/Android in parallel, smoke-checks artifacts,
   generates `SHA256SUMS.txt` + `sbom.cdx.json`, attaches build-provenance
   attestations, and publishes to GitHub Releases. Nothing is pushed to `main`.

## Optional signing secrets (owner-set; absent = honestly labelled unsigned)

| Secret | Effect when present |
|---|---|
| `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` | APKs signed with apksigner, AAB with jarsigner, artifacts named `-signed` |
| `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Tauri updater artifacts (`.sig`) signed with Ed25519 |

Without Android secrets, artifacts are named `-unsigned` and the release notes say so.
The updater additionally needs the owner to set the real Ed25519 public key and
`active: true` in `apps/aegistor/src-tauri/tauri.conf.json` (placeholder shipped).

## UNVERIFIED until real-device / first-runner evidence

- Android VpnService enforcement, foreground-service notification, Quick Settings
  tile, Doze scheduling, on-device SOCKS5/HTTP proxy behaviour (HARDWARE-PENDING).
- Live Stage-4 verification on an Iranian ISP; QR camera scanning.
- `tauri android build` output layout and AAB signing on GitHub-hosted runners
  (first release run is the evidence).
- Store signing / Play submission.

See `AUDIT_AND_TRACEABILITY.md` for the requirement-by-requirement evidence map.
