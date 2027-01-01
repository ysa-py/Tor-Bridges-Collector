/** Local-only state model. Everything here lives in localStorage on this
 * device; nothing is transmitted. Statistics are derived exclusively from
 * real local actions (Stage-1 validations the user ran) — no synthetic
 * history, no invented throughput/latency.
 *
 * All persisted state is treated as untrusted on read: a corrupted or
 * older-shape value must degrade to defaults, never crash the app. */

export type Lang = "fa" | "en";
export type Tab = "home" | "ai" | "topology" | "bridges" | "diagnostics" | "settings";
export type ThemeMode = "dark" | "light" | "system";
export type Severity = "INFO" | "WARN" | "ERROR" | "HEAL";

export interface LogEntry { ts: number; severity: Severity; message: string }

export interface Settings {
  theme: ThemeMode;
  fragEnabled: boolean;
  fragSplitBytes: number;
  fragDelayMs: number;
  tlsProfile: "chrome" | "firefox" | "safari" | "randomized";
  dohUrl: string;
  dotHost: string;
  killSwitch: boolean;
  failoverSensitivity: number; // 0..1
  batterySaver: boolean;
  probeBudgetPerHour: number;
  updateCadenceHours: number;
  mirrors: string[];
}

export const DEFAULT_SETTINGS: Settings = {
  theme: "system", fragEnabled: false, fragSplitBytes: 64, fragDelayMs: 10,
  tlsProfile: "chrome", dohUrl: "", dotHost: "", killSwitch: true,
  failoverSensitivity: 0.5, batterySaver: false, probeBudgetPerHour: 60,
  updateCadenceHours: 6, mirrors: [],
};

/** ISP / anti-DPI profile presets. Local preference only: the waterfall
 * order is a preset suggestion, UNVERIFIED against any real ISP until
 * on-device Stage 2–4 evidence exists. */
export interface IspProfile { id: string; labelFa: string; labelEn: string; waterfall: string[] }
export const ISP_PROFILES: IspProfile[] = [
  { id: "generic", labelFa: "عمومی (پیش‌فرض)", labelEn: "Generic (default)", waterfall: ["webtunnel", "snowflake", "obfs4", "conjure", "meek_lite", "vanilla"] },
  { id: "mci", labelFa: "همراه اول — پیش‌تنظیم محلی", labelEn: "MCI — local preset", waterfall: ["webtunnel", "obfs4", "snowflake", "conjure", "meek_lite", "vanilla"] },
  { id: "irancell", labelFa: "ایرانسل — پیش‌تنظیم محلی", labelEn: "Irancell — local preset", waterfall: ["snowflake", "webtunnel", "obfs4", "meek_lite", "conjure", "vanilla"] },
  { id: "rightel", labelFa: "رایتل — پیش‌تنظیم محلی", labelEn: "Rightel — local preset", waterfall: ["webtunnel", "snowflake", "conjure", "obfs4", "meek_lite", "vanilla"] },
  { id: "fixed", labelFa: "ثابت/ADSL/فیبر — پیش‌تنظیم محلی", labelEn: "Fixed/ADSL/Fiber — local preset", waterfall: ["obfs4", "webtunnel", "snowflake", "conjure", "meek_lite", "vanilla"] },
];

export interface LocalStats {
  /** One entry per explicit user validation run. */
  runs: { ts: number; accepted: number; rejected: number; duplicates: number }[];
  /** Hour-of-day buckets of Stage-1 outcomes (local clock). */
  hourly: { samples: number; ok: number }[];
  /** Per bridge line: number of times it passed Stage-1 locally. */
  perLine: Record<string, number>;
  ewmaAcceptRate: number | null;
}

export function emptyStats(): LocalStats {
  return {
    runs: [], hourly: Array.from({ length: 24 }, () => ({ samples: 0, ok: 0 })),
    perLine: {}, ewmaAcceptRate: null,
  };
}
export const EMPTY_STATS: LocalStats = emptyStats();

const PREFIX = "aegistor-";
export function load<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(PREFIX + key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch { return fallback; }
}
export function save(key: string, value: unknown): void {
  try { localStorage.setItem(PREFIX + key, JSON.stringify(value)); } catch { /* storage full/blocked: non-fatal */ }
}
export function wipeLocal(): void {
  try {
    for (const k of Object.keys(localStorage)) if (k.startsWith(PREFIX)) localStorage.removeItem(k);
  } catch { /* ignore */ }
}

/* ---------- sanitizers for persisted state (untrusted on read) ---------- */

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const num = (v: unknown, fallback: number, min: number, max: number): number =>
  typeof v === "number" && Number.isFinite(v) ? Math.min(max, Math.max(min, v)) : fallback;
const bool = (v: unknown, fallback: boolean): boolean => (typeof v === "boolean" ? v : fallback);
const str = (v: unknown, fallback: string): string => (typeof v === "string" ? v : fallback);

export function loadLang(): Lang {
  return load<unknown>("lang", "fa") === "en" ? "en" : "fa";
}
export function loadString(key: string): string {
  return str(load<unknown>(key, ""), "");
}
export function loadStringArray(key: string): string[] {
  const v = load<unknown>(key, []);
  // Bounded: persisted state is untrusted and must not grow without limit.
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string").slice(-5000) : [];
}
export function loadNumberArray(key: string): number[] {
  const v = load<unknown>(key, []);
  // Bounded (throughput sparkline): an unbounded array would also break
  // Math.max(...samples) with a stack overflow in the UI.
  return Array.isArray(v)
    ? v.filter((x): x is number => typeof x === "number" && Number.isFinite(x) && x >= 0).slice(-1000)
    : [];
}

/** True only for a syntactically valid https URL (mirrors / DoH endpoints
 * must never be plain http; they are stored locally and not contacted). */
export function isHttpsUrl(value: string): boolean {
  try {
    const u = new URL(value);
    return u.protocol === "https:" && u.hostname.length > 0;
  } catch { return false; }
}
export function loadLogs(): LogEntry[] {
  const v = load<unknown>("logs", []);
  if (!Array.isArray(v)) return [];
  const severities: Severity[] = ["INFO", "WARN", "ERROR", "HEAL"];
  return v.filter((e): e is LogEntry =>
    isRecord(e) && typeof e.ts === "number" && Number.isFinite(e.ts) &&
    typeof e.message === "string" && severities.includes(e.severity as Severity),
  ).slice(-200);
}
export function loadSettings(): Settings {
  const v = load<unknown>("settings", {});
  if (!isRecord(v)) return { ...DEFAULT_SETTINGS, mirrors: [] };
  const d = DEFAULT_SETTINGS;
  return {
    theme: v.theme === "dark" || v.theme === "light" ? v.theme : "system",
    fragEnabled: bool(v.fragEnabled, d.fragEnabled),
    fragSplitBytes: Math.round(num(v.fragSplitBytes, d.fragSplitBytes, 1, 1500)),
    fragDelayMs: Math.round(num(v.fragDelayMs, d.fragDelayMs, 0, 1000)),
    tlsProfile: v.tlsProfile === "firefox" || v.tlsProfile === "safari" || v.tlsProfile === "randomized"
      ? v.tlsProfile : "chrome",
    dohUrl: str(v.dohUrl, "").slice(0, 2048),
    dotHost: str(v.dotHost, "").slice(0, 512),
    killSwitch: bool(v.killSwitch, d.killSwitch),
    failoverSensitivity: num(v.failoverSensitivity, d.failoverSensitivity, 0, 1),
    batterySaver: bool(v.batterySaver, d.batterySaver),
    probeBudgetPerHour: Math.round(num(v.probeBudgetPerHour, d.probeBudgetPerHour, 0, 10000)),
    updateCadenceHours: Math.round(num(v.updateCadenceHours, d.updateCadenceHours, 1, 168)),
    mirrors: Array.isArray(v.mirrors)
      ? [...new Set(v.mirrors.filter((x): x is string => typeof x === "string" && isHttpsUrl(x)))].slice(0, 100)
      : [],
  };
}
export function loadStats(): LocalStats {
  const v = load<unknown>("stats", {});
  const out = emptyStats();
  if (!isRecord(v)) return out;
  if (Array.isArray(v.runs)) {
    out.runs = v.runs.filter((r): r is LocalStats["runs"][number] =>
      isRecord(r) && [r.ts, r.accepted, r.rejected, r.duplicates]
        .every((n) => typeof n === "number" && Number.isFinite(n) && n >= 0),
    ).slice(-200);
  }
  if (Array.isArray(v.hourly)) {
    for (let i = 0; i < 24; i++) {
      const h: unknown = v.hourly[i];
      if (isRecord(h)) {
        const samples = num(h.samples, 0, 0, Number.MAX_SAFE_INTEGER);
        out.hourly[i] = { samples, ok: Math.min(samples, num(h.ok, 0, 0, Number.MAX_SAFE_INTEGER)) };
      }
    }
  }
  if (isRecord(v.perLine)) {
    let kept = 0;
    for (const [k, n] of Object.entries(v.perLine)) {
      if (kept >= 5000) break;
      if (typeof n === "number" && Number.isFinite(n) && n > 0) { out.perLine[k] = n; kept++; }
    }
  }
  out.ewmaAcceptRate = typeof v.ewmaAcceptRate === "number" && Number.isFinite(v.ewmaAcceptRate)
    ? Math.min(1, Math.max(0, v.ewmaAcceptRate)) : null;
  return out;
}

/** Record a real validation run into stats (mutates a copy). */
export function recordRun(stats: LocalStats, acceptedLines: string[], rejected: number, duplicates: number): LocalStats {
  const now = new Date();
  const hourly = stats.hourly.map((h) => ({ ...h }));
  while (hourly.length < 24) hourly.push({ samples: 0, ok: 0 });
  const bucket = hourly[now.getHours()] ?? { samples: 0, ok: 0 };
  bucket.samples += acceptedLines.length + rejected;
  bucket.ok += acceptedLines.length;
  hourly[now.getHours()] = bucket;
  const perLine = { ...stats.perLine };
  for (const l of acceptedLines) perLine[l] = (perLine[l] ?? 0) + 1;
  // Bound growth so a huge catalog cannot exhaust localStorage quota.
  const keys = Object.keys(perLine);
  if (keys.length > 5000) for (const k of keys.slice(0, keys.length - 5000)) delete perLine[k];
  const total = acceptedLines.length + rejected;
  const rate = total > 0 ? acceptedLines.length / total : null;
  const ewma = rate === null ? stats.ewmaAcceptRate
    : stats.ewmaAcceptRate === null ? rate : 0.3 * rate + 0.7 * stats.ewmaAcceptRate;
  return {
    runs: [...stats.runs, { ts: now.getTime(), accepted: acceptedLines.length, rejected, duplicates }].slice(-200),
    hourly, perLine, ewmaAcceptRate: ewma,
  };
}

/** Recompute EWMA from recorded runs (the local "retrain" action). */
export function retrain(stats: LocalStats): LocalStats {
  let ewma: number | null = null;
  for (const r of stats.runs) {
    const total = r.accepted + r.rejected;
    if (total === 0) continue;
    const rate = r.accepted / total;
    ewma = ewma === null ? rate : 0.3 * rate + 0.7 * ewma;
  }
  return { ...stats, ewmaAcceptRate: ewma };
}

export function downloadText(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Revoking synchronously can cancel the download in some webviews.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (!navigator.clipboard?.writeText) return false;
    await navigator.clipboard.writeText(text);
    return true;
  } catch { return false; }
}
