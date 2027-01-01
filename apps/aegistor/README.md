# AegisTor app (`apps/aegistor`)

Tauri v2 + React 19 + TypeScript + Tailwind. Consumes `bridge/` outputs from
ysa-py/Tor-Bridges-Collector. No website/web version (filtered in Iran);
compiled native app only, built by GitHub Actions.

## Honesty contract

- A bridge is **VERIFIED only with real Stage-4 data-transfer evidence** on
  the device. Stage-1 syntax validation, CI/runner evidence, and preview
  parsing never produce a VERIFIED label. CI evidence ≠ Iran ISP proof.
- Browser preview is banner-labelled `PREVIEW — NO LIVE DATA`. Preview
  fallbacks do real local computation (Stage-1 parse, export formatting,
  checksummed QR bundle) but verdicts are labelled UNVERIFIED and the native
  Rust parser (`crates/aegistor-core`) is authoritative.
- No fake metrics: throughput, forecast, heatmap and health show real local
  samples or an explicit no-data / UNVERIFIED state. All AI/stats are
  on-device (localStorage); nothing is transmitted, no telemetry exists.

## Modules

1. **Command Center** — AI Smart Connect selects the best Stage-1-valid
   bridge from the local catalog (model score + ISP-profile waterfall rank +
   pin) and explains why; selection only, live connection UNVERIFIED.
   Protection ring reflects real local state (empty / catalog / selected —
   never green-VERIFIED without Stage-4). Throughput sparkline renders only
   from real local samples, else labelled no-data. ISP/anti-DPI profile
   switcher is a local preset, UNVERIFIED against any real ISP.
2. **AI & Predictive Analytics** — health from parsed bridges' local stats,
   24h forecast from local hour-of-day Stage-1 history (UNVERIFIED/no-history
   when empty), local-only ISP/hour heatmap (empty state), transport
   comparison counts, anomaly alerts derived from local data,
   retrain/reset/export-stats (all local).
3. **Network Topology** — Device → Local Proxy/TUN → Anti-DPI → Pluggable
   Transport → Bridge → Guard/Middle/Exit → Target. Middle/exit schematic
   UNVERIFIED; no invented latencies.
4. **Bridge Explorer** — paste/import `.txt`, search + transport filter,
   sort, pin/favorite (localStorage), batch Stage-1 test with progress and
   accepted/rejected/duplicate counts, QR share as copyable checksummed
   chunked payload text + paste-to-import (camera scan UNVERIFIED), copy-first
   Orbot/Tor Browser, torrc and plain export with delivered/skipped counts.
5. **Diagnostics & Error Log** — structured INFO/WARN/ERROR/HEAL stream from
   real local actions, severity filter, Auto-Diagnose & Repair wizard with
   honest per-step results, clock check vs local clock (skew UNVERIFIED, no
   reference contacted), DNS/WebRTC leak hooks labelled UNVERIFIED/not-run,
   sanitized diagnostic bundle copy/download (no bridge lines/hosts/secrets).
6. **Settings & Anti-DPI** — theme dark/light/system with OS sync +
   persistence, FA RTL / EN LTR instant, TLS fragmentation toggle + split
   size/delay, TLS profile select, DoH/DoT fields, kill-switch + failover
   sensitivity, battery/bandwidth probe budget, update cadence, custom
   mirrors list, quick wipe. Settings persist locally; native engine
   enforcement is UNVERIFIED in this build.

Responsive: collapsible sidebar (desktop), bottom nav (mobile),
Ctrl/Cmd+K command palette (keyboard navigable: arrows/Enter/Esc).

## IPC (minimal, no shell/fs exposure)

`app_status`, `parse_bridges`, `export_bridges`, `wipe_cache`, `qr_encode`,
`qr_decode` — all backed by `aegistor-core`. Strict CSP and a minimal
capability (`core:default` only) are set in `src-tauri/`.

Bundle targets: `msi`, `nsis`, `appimage`, `deb`. The updater stays
**disabled** (`plugins.updater.active: false`) with a placeholder pubkey —
the owner must set the real Ed25519 pubkey from the Tauri signing private
key before enabling it. Do not ship an enabled updater with the placeholder.

## Android readiness — UNVERIFIED / HARDWARE-PENDING

None of the following is implemented or tested on hardware yet; each item
needs a real device on an Iranian network before any claim is made:

- **VpnService hook** — Android `VpnService` + TUN interface to capture
  device traffic; must exclude the app's own Tor/PT sockets to avoid loops.
  UNVERIFIED.
- **Foreground service** — persistent notification + `foregroundServiceType`
  for the Tor/PT processes so Android does not kill them. UNVERIFIED.
- **Quick Settings tile** — `TileService` toggling the VPN; state must
  reflect real circuit state, never optimistic "connected". UNVERIFIED.
- **Doze / battery** — Doze whitelist prompt, probe budget honouring
  battery-saver + metered-network signals, wake-lock minimisation.
  HARDWARE-PENDING.
- **Local proxies** — SOCKS5 + HTTP proxy listeners for apps that support
  per-app proxying without VPN mode. UNVERIFIED.
- **Orbot export** — copy-first export already works in UI (delivered/skipped
  counts); deep-link/intent import into Orbot/Tor Browser on a real device
  is UNVERIFIED. conjure lines are skipped for Orbot (unsupported there).
- **PT binaries** — tor/lyrebird/conjure-client as `jniLibs`, executed only
  from `nativeLibraryDir`, signature-verified Tor Expert Bundle. Not wired
  in this skeleton. HARDWARE-PENDING.

## Develop

```bash
cd apps/aegistor
npm install        # generates package-lock.json
npx tsc --noEmit
npm run build
npm run tauri dev  # native shell (requires Rust + platform deps)
```
