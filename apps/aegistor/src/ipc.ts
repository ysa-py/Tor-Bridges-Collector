import { invoke } from "@tauri-apps/api/core";

/** Single frontend copy of the app version (preview badge/status only; the
 * native side reports CARGO_PKG_VERSION). Keep in sync with package.json,
 * src-tauri/Cargo.toml and src-tauri/tauri.conf.json: bump all four
 * together and regenerate package-lock.json / Cargo.lock in the same
 * change. (Importing package.json would need resolveJsonModule.) */
export const APP_VERSION = "1.0.0";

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
  version: string; bridge_count: number; last_parse_unix: number;
  waterfall: string[]; ai_ready: boolean; preview: boolean;
}
export interface ParseResult { accepted: BridgeInfo[]; rejected: number; duplicates: number }
export interface ExportResult { text: string; delivered: number; skipped: number }

export const TRANSPORTS = ["webtunnel", "snowflake", "obfs4", "conjure", "meek_lite", "vanilla"] as const;
/** Deterministic transport prior for preview scoring only — a prior, not a
 * measurement. Native score comes from aegistor-core LinUCB (untrained). */
const PRIOR: Record<string, number> = { webtunnel: 0.9, snowflake: 0.8, obfs4: 0.7, conjure: 0.6, meek_lite: 0.5, vanilla: 0.3 };

/** Same IPC input caps as the native side (src-tauri/src/main.rs), enforced
 * in preview too so behaviour does not diverge between preview and native. */
export const MAX_INPUT_BYTES = 4 * 1024 * 1024;
export const MAX_INPUT_LINES = 50_000;

function validateText(text: string): void {
  const bytes = new TextEncoder().encode(text).length;
  if (bytes > MAX_INPUT_BYTES) throw new Error(`input too large: ${bytes} bytes (limit ${MAX_INPUT_BYTES})`);
  // Match Rust `str::lines().count()`: a trailing newline does not add a
  // line, so preview and native accept exactly the same inputs.
  const lines = text === "" ? 0 : text.split("\n").length - (text.endsWith("\n") ? 1 : 0);
  if (lines > MAX_INPUT_LINES) throw new Error(`too many lines: ${lines} (limit ${MAX_INPUT_LINES})`);
}

export async function getStatus(): Promise<AppStatus> {
  if (!inTauri) return { version: APP_VERSION, bridge_count: 0, last_parse_unix: 0, waterfall: [...TRANSPORTS], ai_ready: false, preview: true };
  return invoke<AppStatus>("app_status");
}

const FINGERPRINT = /^[0-9a-fA-F]{40}$/;
const ALIASES: Record<string, string> = { meek: "meek_lite", "meek-azure": "meek_lite" };
/** Transports whose listed address is a documentation placeholder. */
const PLACEHOLDER = new Set(["snowflake", "meek_lite", "webtunnel"]);

function isReservedIpv4(host: string): boolean | null {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((n) => n > 255)) return true; // malformed IPv4-looking host: reject
  const [a, b, c] = o as [number, number, number, number];
  return a === 0 || a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224 ||
    (a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) || (a === 100 && b >= 64 && b <= 127) ||
    host === "255.255.255.255";
}

/** Preview Stage-1 parser mirroring the aegistor-core grammar as closely as
 * practical: transport aliases, explicit `vanilla`, per-transport required
 * material (obfs4 cert+fingerprint, https url for webtunnel/snowflake/
 * meek_lite, fingerprint otherwise), duplicate-param and reserved-address
 * rejection, canonical line + canonical dedup key. The native parser stays
 * authoritative; preview verdicts are labelled UNVERIFIED. */
function previewParse(text: string): ParseResult {
  validateText(text);
  const accepted: BridgeInfo[] = [];
  const seen = new Set<string>();
  let rejected = 0, duplicates = 0;
  for (const raw of text.split(/\r?\n/)) {
    let line = raw.trim().replace(/^["']+|["']+$/g, "").trim();
    while (line.endsWith(",") || line.endsWith(";")) line = line.slice(0, -1).trimEnd();
    if (!line || line.startsWith("#")) continue;
    const reject = () => { rejected++; };
    if (line.length > 4096 || /[^\x20-\x7e]/.test(line)) { reject(); continue; }
    line = line.replace(/^Bridge\s+/i, "");
    const parts = line.split(/\s+/);
    const first = (parts[0] ?? "").toLowerCase();
    const looksEndpoint = (parts[0] ?? "").startsWith("[") || /:\d+$/.test(parts[0] ?? "");
    let transport = "vanilla", idx = 0;
    if (!looksEndpoint) {
      const name = ALIASES[first] ?? first;
      if (!(TRANSPORTS as readonly string[]).includes(name)) { reject(); continue; }
      transport = name; idx = 1;
    }
    const ep = parts[idx] ?? "";
    const m = ep.match(/^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/) ??
      ep.match(/^([A-Za-z0-9._-]+):(\d{1,5})$/);
    if (!m) { reject(); continue; }
    const host = m[1] ?? "";
    const port = Number(m[2]);
    if (port < 1 || port > 65535) { reject(); continue; }
    const reserved = isReservedIpv4(host);
    if (reserved === true && !PLACEHOLDER.has(transport)) { reject(); continue; }
    if (host.includes(":") && !PLACEHOLDER.has(transport) &&
        (/^::1$/i.test(host) || /^::$/.test(host) || /^fe[89ab]/i.test(host) ||
         /^f[cd]/i.test(host) || /^2001:db8:/i.test(host) || /^ff/i.test(host))) { reject(); continue; }

    let fingerprint: string | null = null;
    const params = new Map<string, string>();
    let bad = false;
    for (const tok of parts.slice(idx + 1)) {
      const eq = tok.indexOf("=");
      if (eq > 0) {
        const k = tok.slice(0, eq).toLowerCase(), v = tok.slice(eq + 1);
        if (!v || params.has(k)) { bad = true; break; }
        params.set(k, v);
      } else if (fingerprint === null && FINGERPRINT.test(tok)) {
        fingerprint = tok.toUpperCase();
      } else { bad = true; break; }
    }
    if (bad) { reject(); continue; }
    const fpParam = params.get("fingerprint");
    if (fpParam !== undefined) {
      if (!FINGERPRINT.test(fpParam) ||
          (fingerprint !== null && fingerprint !== fpParam.toUpperCase())) { reject(); continue; }
      fingerprint = fpParam.toUpperCase();
    }
    if (transport === "obfs4") {
      const cert = params.get("cert") ?? "";
      const iat = params.get("iat-mode");
      if (cert.length < 40 || !/^[A-Za-z0-9+/=]+$/.test(cert) ||
          (iat !== undefined && !["0", "1", "2"].includes(iat)) || !fingerprint) { reject(); continue; }
    } else if (transport === "webtunnel" || transport === "snowflake" || transport === "meek_lite") {
      if (!(params.get("url") ?? "").startsWith("https://") ||
          (transport !== "meek_lite" && !fingerprint)) { reject(); continue; }
    } else if (!fingerprint) { reject(); continue; }

    const key = `${transport}|${host.toLowerCase()}|${port}|${fingerprint ?? ""}`;
    if (seen.has(key)) { duplicates++; continue; }
    seen.add(key);
    const hostOut = host.includes(":") ? `[${host}]` : host;
    const paramStr = [...params.entries()]
      .filter(([k]) => k !== "fingerprint")
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => ` ${k}=${v}`).join("");
    const canonical = `${transport === "vanilla" ? "" : `${transport} `}${hostOut}:${port}` +
      `${fingerprint ? ` ${fingerprint}` : ""}${paramStr}`;
    accepted.push({
      line: canonical, transport, host, port,
      verdict: "SYNTAX VALID (preview parser) — UNVERIFIED",
      score: PRIOR[transport] ?? 0.3,
      explanation: `preview prior for ${transport}; no network evidence`,
    });
  }
  return { accepted, rejected, duplicates };
}

export async function parseBridges(text: string): Promise<ParseResult> {
  if (!inTauri) return previewParse(text);
  const r = await invoke<ParseResult>("parse_bridges", { text });
  // Defence in depth: a non-finite score would serialize as null and crash
  // score.toFixed() in the UI. Native already sanitizes; never trust IPC.
  for (const b of r.accepted) if (!Number.isFinite(b.score)) b.score = 0;
  return r;
}

export async function exportBridges(text: string, format: string): Promise<ExportResult> {
  if (!["orbot", "torrc", "plain"].includes(format)) {
    throw new Error(`unknown export format: ${JSON.stringify(format)} (expected orbot|torrc|plain)`);
  }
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
  return invoke<ExportResult>("export_bridges", { text, format });
}

async function sha256Hex(s: string): Promise<string> {
  if (!crypto?.subtle) {
    throw new Error("WebCrypto unavailable (needs a secure context); QR bundle checksum cannot be computed in this preview");
  }
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function b64EncodeUtf8(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}
function b64DecodeUtf8(s: string): string {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s) || s.length % 4 !== 0) {
    throw new Error("invalid base64 payload");
  }
  const bin = atob(s);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

/** QR-share payload: checksummed AEGISTOR-BUNDLE-v1, base64-armoured (the
 * raw bundle contains newlines, so unarmoured chunks could not survive
 * copy/paste reassembly), split into single-line
 * `AEGISTOR-QR i/total payload` chunks. Identical wire format to the
 * native side, so preview and native payloads are interchangeable.
 * Copyable text only — camera scanning is UNVERIFIED/not implemented. */
export async function qrEncode(lines: string[]): Promise<string[]> {
  if (inTauri) return invoke<string[]>("qr_encode", { lines });
  if (!lines.length) throw new Error("nothing to encode: no bridge lines");
  if (lines.length > 5000) throw new Error(`too many lines: ${lines.length} (limit 5000)`);
  // Same per-line/total caps as native qr_encode, so preview cannot build
  // a payload the native side would have refused to create.
  let totalBytes = 0;
  for (const line of lines) {
    const n = new TextEncoder().encode(line).length;
    if (!line.trim() || n > 4096) throw new Error("bridge line empty or longer than 4096 bytes");
    totalBytes += n;
    if (totalBytes > MAX_INPUT_BYTES) throw new Error("payload too large");
  }
  const json = JSON.stringify({ created_at_unix: Math.floor(Date.now() / 1000), source: "aegistor-preview", lines });
  const bundle = `AEGISTOR-BUNDLE-v1\n${await sha256Hex(json)}\n${json}`;
  const armoured = b64EncodeUtf8(bundle);
  const max = 700, total = Math.max(1, Math.ceil(armoured.length / max));
  return Array.from({ length: total }, (_, i) => `AEGISTOR-QR ${i + 1}/${total} ${armoured.slice(i * max, (i + 1) * max)}`);
}

export async function qrDecode(text: string): Promise<string[]> {
  if (inTauri) return invoke<string[]>("qr_decode", { text });
  validateText(text);
  const parts: [number, number, string][] = [];
  for (const raw of text.split(/\r?\n/)) {
    if (!raw.trim()) continue;
    // Real chunks are <=700 payload chars + header; cap before regex work
    // (mirrors native MAX_QR_CHUNK_BYTES).
    if (raw.length > 2048) throw new Error("QR chunk line too long");
    const m = raw.match(/^AEGISTOR-QR (\d+)\/(\d+) (\S+)$/);
    if (!m) throw new Error("bad QR chunk header (every non-empty line must be an AEGISTOR-QR chunk)");
    parts.push([Number(m[1]), Number(m[2]), m[3] ?? ""]);
  }
  if (!parts.length) throw new Error("no AEGISTOR-QR chunks found");
  const total = parts[0]?.[1] ?? 0;
  if (parts.length !== total || parts.some((p) => p[1] !== total)) {
    throw new Error(`incomplete payload: ${parts.length}/${total} chunks`);
  }
  const sorted = [...parts].sort((a, b) => a[0] - b[0]);
  if (sorted.some((p, i) => p[0] !== i + 1)) throw new Error("missing or duplicate QR chunk");
  const bundle = b64DecodeUtf8(sorted.map((p) => p[2]).join(""));
  const seg = bundle.split("\n");
  if (seg[0] !== "AEGISTOR-BUNDLE-v1" || seg.length < 3) throw new Error("not an AegisTor bundle");
  const json = seg.slice(2).join("\n");
  if ((await sha256Hex(json)) !== seg[1]) throw new Error("bundle checksum mismatch (corrupt or tampered)");
  const parsed = JSON.parse(json) as { lines?: unknown };
  if (!Array.isArray(parsed.lines) || !parsed.lines.every((x) => typeof x === "string")) {
    throw new Error("bundle lines missing or not strings");
  }
  return parsed.lines as string[];
}

export async function wipeCache(): Promise<string> {
  if (!inTauri) return "preview: local state wiped in browser storage only";
  return invoke<string>("wipe_cache");
}
