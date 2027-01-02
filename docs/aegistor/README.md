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

## Owner-apply: CI/release workflows (required, one time)

The GitHub App used to author this branch cannot push `.github/workflows/*`
(GitHub returns 403 for workflow files), so the seven AegisTor/AI workflow
files exist locally but are **not** in the remote PR until the repository
owner applies them. `owner-apply-workflows.patch` (in this directory)
creates exactly these seven files and nothing else: `ci-verify.yml`,
`build-release.yml`, `ai-autofix.yml`, `ai-autonomous-review-merge.yml`,
`ai-evolution-optimizer.yml`, `ai-rollback-bisect.yml`,
`ai-weekly-health-report.yml`.

```sh
git checkout feat/aegistor
git pull
ls .github/workflows/ci-verify.yml .github/workflows/build-release.yml .github/workflows/ai-autofix.yml  # expect: No such file
git apply --check docs/aegistor/owner-apply-workflows.patch
git apply docs/aegistor/owner-apply-workflows.patch
git add .github/workflows/ci-verify.yml .github/workflows/build-release.yml .github/workflows/ai-autofix.yml .github/workflows/ai-autonomous-review-merge.yml .github/workflows/ai-evolution-optimizer.yml .github/workflows/ai-rollback-bisect.yml .github/workflows/ai-weekly-health-report.yml
git commit -m "ci(aegistor): path-filtered verify + release + AI automation workflows"
git push
```

If either file already exists, do not apply the patch (it creates new files
and will fail); diff against the patch instead. After the push, app CI is
path-filtered (`apps/aegistor/**`, `crates/aegistor-core/**`, …), so the
hourly collector bot commits touching only `bridge/**` never trigger it.

## AI automation workflows (owner-applied, gated, honest)

Five workflows automate repair/review/evolution/rollback/reporting. They
never push to `main`, never force-push, never merge with `--admin`
(branch protection decides), never write bot-owned `bridge/**`, and never
disturb the hourly collector fusion (`[skip ci]` commits). Putting
`[skip ai]` in a commit message disables autofix/rollback for it; putting
it in an AI PR title disables auto-merge. `ai_self_healing.yml` keeps its
existing collector diagnostics role; these workflows add only the gated
PR path.

| Workflow | Trigger | Behaviour |
|---|---|---|
| `ai-autofix.yml` | failure of AegisTor CI Verify / Build & Release / TorShield-IR Bridge Intelligence, or dispatch | Redacts failed logs, routes a fix via the Rust `ai_agent` binary (`crates/ai-agent`), local gates, opens `ai-fix/<run>-<slug>` PR via `GH_PAT_AUTOFIX`. Circuit breakers: max 2 attempts per error-hash, max 3 open AI PRs, diff ≤ 250. No patch ⇒ deduped `needs-human-review` issue, never an invented fix. |
| `ai-autonomous-review-merge.yml` | AI PR events, CI Verify completion, or dispatch | Cross-model review preferring a different provider than the author. Auto-approve (bot) + squash-merge (PAT) ONLY if CI green, diff ≤ 250 (fix) / 400 (evolution/revert), no workflow/secret-policy/protection/updater-signing/`ai_agent`-self paths, anti-cheating checks pass, and review is APPROVE with zero CRITICAL/HIGH. Otherwise `needs-human-review` with reasons. |
| `ai-evolution-optimizer.yml` | Tue/Fri 03:37 UTC + jitter, or dispatch | One bounded upgrade PR (`ai-evolution/<date>-<slug>`, diff ≤ 400); max 1 open evolution PR. Schedule avoids hourly collector minutes. |
| `ai-rollback-bisect.yml` | CI Verify / Main CI failure on `main`, or dispatch | Attributes red `main` to an AI merge since last green (bisect with local gates when ambiguous) and opens an `ai-revert/<pr>-<sha>` PR. Unattributable ⇒ report only. |
| `ai-weekly-health-report.yml` | Mon 04:41 UTC + jitter, or dispatch | Read-only: 7-day workflow success rates, AI PR counts, provider health, secret-presence inventory (names only), `GH_PAT_AUTOFIX` expiry countdown. Fails visibly only if the PAT is absent/expired. |

`GH_PAT_AUTOFIX` is the existing fine-grained PAT (workflows read/write,
**expires 2027-04-01**) already used by `ai_self_healing.yml`; it is used
only to push `ai-*` branches and create/merge their PRs, because PRs
opened with `GITHUB_TOKEN` do not trigger CI. Rotate it before expiry —
the weekly report counts down and warns under 30 days.

Secrets are wired via `env:` only, scoped to the steps that need them;
values are never printed. Names: `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`,
`GROQ_API_KEY`, `MISTRAL_API_KEY`, `HYPERBOLIC_API_KEY`,
`HUGGINGFACE_API_KEY`, `CEREBRAS_API_KEY` (+`_1`..`_3`),
`PORTKEY_API_KEY` (+`_1`..`_3`), `PORTKEY_GATEWAY_URL`,
`PORTKEY_HEALTH_MODEL`, `PORTKEY_PROVIDER_KEY`, `CF_ACCOUNT_ID_1..11`,
`CF_AI_GATEWAY_URL_1..11`, `CF_API_TOKEN_1..11`, `CF_WORKER_ACCOUNT_ID`,
`CF_WORKER_API_TOKEN`, `GH_PAT_AUTOFIX`, `GH_REPO_OWNER`, `GH_REPO_NAME`,
`PROBE_RELAY_URL`, `PROBE_RELAY_TOKEN`, `RIPE_ATLAS_API_KEY`. Absent
secrets degrade honestly (fallback issue/report), never fake success.

`crates/ai-agent/` (Rust `ai_agent` binary, `cargo run --locked --quiet -p ai-agent --bin ai_agent -- …`) is called defensively (absent/failing ⇒ deterministic
fallback, no auto-merge) via its documented CLI
(`crates/ai-agent/README.md`): `redact --file F`;
`route --expect patch --prompt-file F [--log-file F]` (JSON
`{provider, model, parsed:{summary, patch, files, risk, tests}}`);
`review --prompt-file F` (JSON `{provider, model, parsed:{verdict,
findings}}` — cross-model preference is enforced by removing the patch
author's provider credentials from the review step environment, plus a
same-provider refusal check); `gates --mode ai-fix|ai-upgrade
--diff-file F`; `health`. Provider health memory
(`.ai-agent-health.json`) is persisted between runs via `actions/cache`.

## App icons

`apps/aegistor/src-tauri/icons/icon.svg` is the committed icon source of
truth; the generated `32x32.png`, `128x128.png`, `128x128@2x.png`,
`icon.png`, `icon.ico` and `icon.icns` beside it are also committed. Both
build jobs in `build-release.yml` (desktop and Android) regenerate the icon
set from the SVG before building — and, on Android, before `tauri android
init` — with, from `apps/aegistor`:

```sh
npx tauri icon src-tauri/icons/icon.svg --output src-tauri/icons
```

Edit the SVG, not the generated files, then re-run that command locally and
commit the regenerated set.

## Trigger the first release (v1.0.0)

Full draft notes and the exact owner command sequence (apply patch, then
tag) are in [`RELEASE-v1.0.0.md`](RELEASE-v1.0.0.md). Summary:

1. Apply the owner patch above and push it (one time).
2. Merge the AegisTor PR into `main` (owner action; branch protection
   respected, never force-push), and confirm the **AegisTor CI Verify**
   workflow is green on `main`.
3. Tag and push: `git tag v1.0.0 && git push origin v1.0.0` — or run the
   **AegisTor Build & Release** workflow manually (`workflow_dispatch`, set
   `publish=true` to publish instead of drafting).
4. The workflow builds Windows/Linux/Android in parallel, smoke-checks
   artifacts (required families: `.msi`, `-setup.exe`, portable `.exe`,
   `.AppImage`, `.deb`, per-ABI + universal `.apk`, `.aab`), generates
   `latest.json` (Tauri updater manifest; only platforms with a real
   `.sig` are listed), `android-metadata.json` (per-ABI inventory with
   SHA-256; `version_code` is `null`/UNVERIFIED until `gen/android` is
   committed), the offline `aegistor-bridges-<version>.aegis` bridge pack
   (manifest + `bridge/iran_likely_working_*.txt` at the tag commit;
   likely-working is **not** Stage-4 VERIFIED), `SHA256SUMS.txt` +
   `sbom.cdx.json`, attaches build-provenance attestations, and publishes
   to GitHub Releases. Nothing is pushed to `main`.

> Internal versions are already `1.0.0`, matching the `v1.0.0` tag.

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
- AI automation workflows on GitHub-hosted runners (first real
  failure/review/merge/rollback cycle is the evidence); `ai_agent`
  live provider routing/review with real keys (Rust crate landed; workflows call its documented CLI).
- Store signing / Play submission.

See `AUDIT_AND_TRACEABILITY.md` for the requirement-by-requirement evidence map.
