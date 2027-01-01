import { invoke } from "@tauri-apps/api/core";

/** True only inside the compiled Tauri app. In a plain browser this is an
 * offline UI preview and must be labelled as such — never as live data.
 * Preview fallbacks do REAL local computation (Stage-1 syntax parse, export
 * formatting, checksummed QR bundle) so the UI is testable, but the native
 * Rust parser in aegistor-core is authoritative and preview verdicts are
 * labelled UNVERIFIED. No fallback invents network measurements. */
export const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export interface BridgeInfo {
  line: string; transport: string; host: string; port: number;
  verdict: string; score: number; explanation: string;
}
export interface AppStatus {
  version: string; bridge_count: number; waterfall: string[];
  ai_ready: boolean; preview: boolean;
}
export interface ParseResult { accepted: BridgeInfo[]; rejected: number; duplicates: number }
export interface ExportResult { text: string; delivered: number; skipped: number }

export const TRANSPORTS = ["webtunnel", "snowflake", "obfs4", "conjure", "meek_lite", "vanilla"] as const;
/** Deterministic transport prior for preview scoring only — a prior, not a
 * measurement. Native score comes from aegistor-core LinUCB. */
const PRIOR: Record<string, number> = { webtunnel: 0.9, snowflake: 0.8, obfs4: 0.7, conjure: 0.6, meek_lite: 0.5, vanilla: 0.3 };

export async function getStatus(): Promise<AppStatus> {
  if (!inTauri) return { version: "0.1.0", bridge_count: 0, waterfall: [...TRANSPORTS], ai_ready: false, preview: true };
  return invoke<AppStatus>("app_status");
}

/** Preview Stage-1 parser mirroring the bridge-line grammar shape:
 * `[transport] host:port [40-hex fingerprint] [key=value ...]`.
 * Conservative; the native parser may accept/reject differently. */
function previewParse(text: string): ParseResult {
  const accepted: BridgeInfo[] = [];
  const seen = new Set<string>();
  let rejected = 0, duplicates = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim().replace(/^Bridge\s+/i, "");
    if (!line || line.startsWith("#")) continue;
    const parts = line.split(/\s+/);
    let transport = "vanilla", idx = 0;
    const first = parts[0].toLowerCase();
    if ((TRANSPORTS as readonly string[]).includes(first) && first !== "vanilla") { transport = first; idx = 1; }
    const m = (parts[idx] ?? "").match(/^\[?([0-9a-fA-F:.]+|[a-zA-Z0-9.-]+)\]?:(\d{1,5})$/);
    const port = m ? Number(m[2]) : 0;
    const rest = parts.slice(idx + 1);
    const paramsOk = rest.every((p, i) => (i === 0 && /^[0-9a-fA-F]{40}$/.test(p)) || /^[A-Za-z0-9_-]+=\S+$/.test(p));
    if (!m || port < 1 || port > 65535 || !paramsOk) { rejected++; continue; }
    const key = line.toLowerCase();
    if (seen.has(key)) { duplicates++; continue; }
    seen.add(key);
    accepted.push({
      line, transport, host: m[1], port,
      verdict: "SYNTAX VALID (preview parser) — UNVERIFIED",
      score: PRIOR[transport] ?? 0.3,
      explanation: `preview prior for ${transport}; no network evidence`,
    });
  }
  return { accepted, rejected, duplicates };
}

export async function parseBridges(text: string): Promise<ParseResult> {
  if (!inTauri) return previewParse(text);
  return invoke("parse_bridges", { text });
}

export async function exportBridges(text: string, format: string): Promise<ExportResult> {
  if (!inTauri) {
    const { accepted } = previewParse(text);
    const lines: string[] = [];
    let skipped = 0;
    for (const b of accepted) {
      if (format === "orbot" && b.transport === "conjure") { skipped++; continue; }
      lines.push(format === "torrc" ? `Bridge ${b.line}` : b.line);
    }
    return { text: lines.join("\n"), delivered: lines.length, skipped };
  }
  return invoke("export_bridges", { text, format });
}

async function sha256Hex(s: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** QR-share payload: checksummed AEGISTOR-BUNDLE-v1 split into
 * `AEGISTOR-QR i/total payload` chunks (same wire format as aegistor-core
 * sync_bundle, so preview and native payloads are interchangeable).
 * Copyable text only — camera scanning is UNVERIFIED/not implemented. */
export async function qrEncode(lines: string[]): Promise<string[]> {
  if (inTauri) return invoke<string[]>("qr_encode", { lines });
  const json = JSON.stringify({ created_at_unix: Math.floor(Date.now() / 1000), source: "aegistor-preview", lines });
  const bundle = `AEGISTOR-BUNDLE-v1\n${await sha256Hex(json)}\n${json}`;
  const max = 700, total = Math.max(1, Math.ceil(bundle.length / max));
  return Array.from({ length: total }, (_, i) => `AEGISTOR-QR ${i + 1}/${total} ${bundle.slice(i * max, (i + 1) * max)}`);
}

export async function qrDecode(text: string): Promise<string[]> {
  if (inTauri) return invoke<string[]>("qr_decode", { text });
  const parts: [number, number, string][] = [];
  for (const raw of text.split(/\r?\n/)) {
    const m = raw.trim().match(/^AEGISTOR-QR (\d+)\/(\d+) (.*)$/);
    if (m) parts.push([Number(m[1]), Number(m[2]), m[3]]);
  }
  if (!parts.length) throw new Error("no AEGISTOR-QR chunks found");
  const total = parts[0][1];
  if (parts.length !== total) throw new Error(`incomplete payload: ${parts.length}/${total} chunks`);
  const bundle = parts.sort((a, b) => a[0] - b[0]).map((p) => p[2]).join("");
  const seg = bundle.split("\n");
  if (seg[0] !== "AEGISTOR-BUNDLE-v1" || seg.length < 3) throw new Error("not an AegisTor bundle");
  const json = seg.slice(2).join("\n");
  if ((await sha256Hex(json)) !== seg[1]) throw new Error("bundle checksum mismatch (corrupt or tampered)");
  const parsed = JSON.parse(json) as { lines?: unknown };
  if (!Array.isArray(parsed.lines)) throw new Error("bundle has no lines");
  return parsed.lines.filter((x): x is string => typeof x === "string");
}

export async function wipeCache(): Promise<string> {
  if (!inTauri) return "preview: local state wiped in browser storage only";
  return invoke<string>("wipe_cache");
}
