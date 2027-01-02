# AegisTor v1.0.0 — draft release notes

> Status: **DRAFT — not tagged, not published.** This file is the draft
> release text plus the exact owner commands. Nothing here has been run
> against GitHub yet; the first real workflow run is the evidence.

## What is AegisTor

AegisTor ("Intelligent Shield for Tor") is a compiled, offline-first
cross-platform client (Tauri v2: Rust core + React/TypeScript UI) that
consumes the `bridge/` outputs of `ysa-py/Tor-Bridges-Collector`. It is
**not a website** — it ships as native binaries via GitHub Releases:
Windows x64, Linux x64 and Android (arm64-v8a / armeabi-v7a).

## Highlights

- Honest 4-stage bridge verification: a bridge is **VERIFIED** only with
  real Stage-4 evidence (a Tor circuit built through it with bytes
  actually transferred). Syntax (S1), TCP reachability (S2) and
  transport/TLS handshake (S3) are labelled "not verified". CI/runner
  evidence is never presented as on-device Iran-ISP verification.
- Strict bridge parsing/healing for obfs4, webtunnel, snowflake,
  conjure, meek-lite and vanilla (+ Orbot lines). The transport is always
  derived from the bridge line itself, never from a filename or a stored
  label; invalid lines are never published as verified.
- Anti-DPI primitives: adaptive waterfall, TLS ClientHello fragmentation
  planning, TLS fingerprint profiles, keep-alive jitter, DoH/DoT config
  with DNS-poisoning heuristic, Happy Eyeballs ordering, RST/RTT/
  throughput failover, kill-switch / split-tunnel policy and
  network-transition handover.
- Offline local AI (no cloud, no external API, no telemetry): LinUCB +
  decayed Thompson/EWMA bandit ranking, CUSUM anomaly detection, 24h
  stability forecast, DPI failure-mode classification with
  countermeasures, explainable decisions, battery/metered-aware probe
  intervals.
- Signed sync: manifest SHA-256, Ed25519 verify-only snapshots, offline
  bundle + QR chunking, last-known-good rollback.
- Persian (RTL) / English (LTR) UI, dark/light/system themes, strict
  CSP, minimal capability IPC (no shell/fs exposure to the frontend).
  Offline/preview/no-data states are banner-labelled; there are no fake
  metrics.
- Collector infrastructure untouched: the hourly bridge-fusion bot jobs
  keep working; app CI is path-filtered so bot commits never trigger it.

## Downloads (produced by the release workflow)

| Platform | Assets |
|---|---|
| Windows x64 | `*.msi`, `*-setup.exe` (NSIS), `AegisTor-portable.exe` (needs Edge WebView2 runtime) |
| Linux x64 | `*.AppImage`, `*.deb` |
| Android | `AegisTor-arm64-v8a-*.apk`, `AegisTor-armeabi-v7a-*.apk`, `AegisTor-universal-*.apk`, `AegisTor-*.aab` |
| Integrity | `SHA256SUMS.txt`, `sbom.cdx.json` (CycloneDX SBOM), build-provenance attestations |
| Update metadata | `latest.json` (Tauri updater manifest; only `.sig`-signed platforms listed), `android-metadata.json` (per-ABI SHA-256 inventory; `version_code` null/UNVERIFIED) |
| Offline bridges | `aegistor-bridges-1.0.0.aegis` (manifest + `iran_likely_working_*.txt`; likely-working ≠ Stage-4 VERIFIED) |

Verify downloads against `SHA256SUMS.txt` before installing.

Signing honesty: if the `ANDROID_KEYSTORE_*` secrets are not configured,
Android assets are named `-unsigned` and the generated release notes say
so — they must not be treated as a signed release, cannot be installed
over a signed build and cannot be published to Play. Tauri updater
artifacts (`.sig`) are included only if the updater signing key secret
is configured and the updater is enabled in `tauri.conf.json`.

## Known limitations / UNVERIFIED

- No live Stage-4 verification on an Iranian ISP yet; no bridge is
  labelled VERIFIED without real data-transfer evidence.
- Android VpnService enforcement, foreground-service notification, Quick
  Settings tile, Doze scheduling and on-device proxy behaviour are
  HARDWARE-PENDING (real-device evidence required).
- `tauri android build` output layout, AAB signing and the desktop
  bundles are UNVERIFIED until the first run on GitHub-hosted runners.
- Internal versions are already bumped to `1.0.0` (package.json,
  package-lock.json, src-tauri Cargo.toml/Cargo.lock, tauri.conf.json,
  aegistor-core, APP_VERSION), matching the `v1.0.0` tag.

---

## Owner commands (exact sequence — do not skip steps)

The GitHub App that authored the `feat/aegistor` branch cannot push
`.github/workflows/*` (GitHub returns 403), so the seven workflows are
applied by the repository owner from
`docs/aegistor/owner-apply-workflows.patch`, which creates exactly
`ci-verify.yml`, `build-release.yml`, `ai-autofix.yml`,
`ai-autonomous-review-merge.yml`, `ai-evolution-optimizer.yml`,
`ai-rollback-bisect.yml` and `ai-weekly-health-report.yml` under
`.github/workflows/` and nothing else. The five `ai-*.yml` workflows
stay inactive until that patch is applied and their secrets exist;
`GH_PAT_AUTOFIX` expires 2027-04-01 (weekly report counts down).

### 1. Apply the workflows patch (one time, on the PR branch)

```sh
git checkout feat/aegistor
git pull
ls .github/workflows/ci-verify.yml .github/workflows/build-release.yml .github/workflows/ai-autofix.yml
# expect: No such file or directory (if either exists, STOP: do not apply
# the patch; diff against it instead)
git apply --check docs/aegistor/owner-apply-workflows.patch
git apply docs/aegistor/owner-apply-workflows.patch
git add .github/workflows/ci-verify.yml .github/workflows/build-release.yml .github/workflows/ai-autofix.yml .github/workflows/ai-autonomous-review-merge.yml .github/workflows/ai-evolution-optimizer.yml .github/workflows/ai-rollback-bisect.yml .github/workflows/ai-weekly-health-report.yml
git commit -m "ci(aegistor): path-filtered verify + release + AI automation workflows"
git push
```

Then wait for the **AegisTor CI Verify** workflow on the PR and fix/report
any red job before merging. (App CI is path-filtered; hourly collector
bot commits touching only `bridge/**` never trigger it.)

### 2. Merge to main (owner action)

Merge the AegisTor PR into `main` through the normal branch-protection
flow. Never force-push. Confirm **AegisTor CI Verify** is green on
`main`.

### 3. Tag v1.0.0 (this triggers build + publish)

```sh
git checkout main
git pull
git tag v1.0.0
git push origin v1.0.0
```

The tag push runs **AegisTor Build & Release**: Windows/Linux/Android
builds in parallel, artifact smoke checks, `SHA256SUMS.txt` +
`sbom.cdx.json` generation, build-provenance attestation, then publish
to GitHub Releases. Nothing is pushed to `main` by the workflow.

Alternative without a tag: run **AegisTor Build & Release** manually
(`workflow_dispatch`) — with `publish=false` (default) it leaves a draft
release for inspection; set `publish=true` to publish, and
`prerelease=true` to mark it a prerelease.

### 5. Verify the published release

- All asset families present: `.msi`, `-setup.exe`,
  `AegisTor-portable.exe`, `.AppImage`, `.deb`, per-ABI + universal
  `.apk`, `.aab`, `SHA256SUMS.txt`, `sbom.cdx.json`, `latest.json`,
  `android-metadata.json`, `aegistor-bridges-1.0.0.aegis`.
- `sha256sum --check SHA256SUMS.txt` passes on downloaded assets.
- Android assets say `-signed` only if the keystore secrets were set;
  `-unsigned` means unsigned, honestly labelled.
- Install and smoke-test on a real Android phone and a Windows/Linux
  machine before announcing; record the result (device, ISP, Stage-4
  evidence) — until then those paths stay UNVERIFIED.
