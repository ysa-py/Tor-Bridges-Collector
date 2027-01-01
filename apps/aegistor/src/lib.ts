/** Local-only state model. Everything here lives in localStorage on this
 * device; nothing is transmitted. Statistics are derived exclusively from
 * real local actions (Stage-1 validations the user ran) — no synthetic
 * history, no invented throughput/latency. */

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

export const EMPTY_STATS: LocalStats = {
  runs: [], hourly: Array.from({ length: 24 }, () => ({ samples: 0, ok: 0 })),
  perLine: {}, ewmaAcceptRate: null,
};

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

/** Record a real validation run into stats (mutates a copy). */
export function recordRun(stats: LocalStats, acceptedLines: string[], rejected: number, duplicates: number): LocalStats {
  const now = new Date();
  const hourly = stats.hourly.map((h) => ({ ...h }));
  const bucket = hourly[now.getHours()];
  bucket.samples += acceptedLines.length + rejected;
  bucket.ok += acceptedLines.length;
  const perLine = { ...stats.perLine };
  for (const l of acceptedLines) perLine[l] = (perLine[l] ?? 0) + 1;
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
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

export async function copyText(text: string): Promise<boolean> {
  try { await navigator.clipboard.writeText(text); return true; } catch { return false; }
}
