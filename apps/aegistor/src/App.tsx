import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import {
  APP_VERSION, exportBridges, getStatus, inTauri, MAX_INPUT_BYTES, MAX_INPUT_LINES,
  parseBridges, qrDecode, qrEncode, wipeCache,
  TRANSPORTS, type AppStatus, type BridgeInfo,
} from "./ipc";
import {
  copyText, DEFAULT_SETTINGS, downloadText, emptyStats, isHttpsUrl, ISP_PROFILES, loadLang, loadLogs,
  loadNumberArray, loadSettings, loadStats, loadString, loadStringArray, recordRun,
  retrain, save, wipeLocal, type Lang, type LocalStats, type LogEntry, type Settings,
  type Severity, type Tab,
} from "./lib";

/** AegisTor UI. Honesty rules enforced throughout:
 * - VERIFIED only with Stage-4 data-transfer evidence (none exists in this
 *   build, so nothing is ever labelled VERIFIED here).
 * - Preview / no-data states are banner-labelled; CI evidence != Iran ISP proof.
 * - Every number shown comes from real local state or is shown as "—". */

const T = {
  fa: {
    title: "AegisTor — سپر هوشمند Tor", home: "مرکز فرمان", ai: "هوش مصنوعی و پیش‌بینی",
    topology: "توپولوژی شبکه", bridges: "کاوشگر پل‌ها", diagnostics: "تشخیص و خطا", settings: "تنظیمات و ضد DPI",
    connect: "اتصال هوشمند با AI", preview: "پیش‌نمایش آفلاین UI — دادهٔ زنده نیست؛ پل VERIFIED فقط با انتقال واقعی داده (مرحله ۴) ثابت می‌شود.",
    honest: "شواهد CI ≠ اثبات روی ISP ایران؛ برچسب‌ها صادقانه‌اند.",
    noBridges: "هنوز پلی در کاتالوگ محلی نیست — از «کاوشگر پل‌ها» خطوط پل را وارد کنید.",
    noData: "داده‌ای نیست", unverified: "UNVERIFIED", collapse: "جمع‌کردن نوار کناری",
    paletteHint: "Ctrl/Cmd+K — پالت فرمان", searchActions: "جستجوی نما یا کنش…",
    activeBridge: "پل فعال (انتخاب محلی)", noActive: "پل فعالی انتخاب نشده است.",
    throughput: "گذردهی (نمونه‌های محلی واقعی)", throughputNone: "نمونهٔ گذردهی واقعی وجود ندارد — اتصال زندهٔ Tor در این بیلد برقرار نمی‌شود؛ نمودار ساختگی نمایش داده نمی‌شود.",
    ispProfile: "پروفایل ISP / ضد DPI (فقط محلی)", waterfall: "آبشار ترنسپورت",
    why: "چرا این پل؟", selectedOnly: "فقط انتخاب محلی است — اتصال زنده، مراحل ۲ تا ۴ و VERIFIED همگی UNVERIFIED هستند تا شواهد انتقال داده روی همین دستگاه ثبت شود.",
    catalog: "کاتالوگ محلی", syntaxValid: "معتبر نحوی (مرحله ۱)",
  },
  en: {
    title: "AegisTor — Intelligent Shield for Tor", home: "Command Center", ai: "AI & Predictive Analytics",
    topology: "Network Topology", bridges: "Bridge Explorer", diagnostics: "Diagnostics & Error Log", settings: "Settings & Anti-DPI",
    connect: "AI Smart Connect", preview: "Offline UI preview — not live data; a bridge is VERIFIED only with real Stage-4 data transfer.",
    honest: "CI evidence ≠ proof on an Iranian ISP; labels stay honest.",
    noBridges: "No bridges in the local catalog yet — import bridge lines in Bridge Explorer.",
    noData: "No data", unverified: "UNVERIFIED", collapse: "Collapse sidebar",
    paletteHint: "Ctrl/Cmd+K — command palette", searchActions: "Search views or actions…",
    activeBridge: "Active bridge (local selection)", noActive: "No active bridge selected.",
    throughput: "Throughput (real local samples)", throughputNone: "No real throughput samples exist — this build does not establish a live Tor connection; no chart is fabricated.",
    ispProfile: "ISP / anti-DPI profile (local only)", waterfall: "Transport waterfall",
    why: "Why this bridge?", selectedOnly: "Local selection only — live connection, Stages 2–4 and VERIFIED all remain UNVERIFIED until data-transfer evidence is recorded on this device.",
    catalog: "Local catalog", syntaxValid: "Syntax-valid (Stage 1)",
  },
} as const;

const card = "rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900";
const btn = "rounded-lg border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800";
const btnPrimary = "rounded-lg bg-emerald-700 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-800 disabled:opacity-50";
const btnOn = "rounded-lg border border-emerald-700 bg-emerald-700 px-3 py-1.5 text-sm font-semibold text-white";
const input = "rounded-lg border border-slate-300 bg-transparent px-2 py-1.5 text-sm dark:border-slate-700";
const badge = "rounded-full px-2 py-0.5 text-xs font-semibold";

export default function App() {
  const [lang, setLang] = useState<Lang>(loadLang);
  const [settings, setSettings] = useState<Settings>(loadSettings);
  const [tab, setTab] = useState<Tab>("home");
  const [collapsed, setCollapsed] = useState(false);
  const [palette, setPalette] = useState(false);
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [bridges, setBridges] = useState<BridgeInfo[]>([]);
  const [counts, setCounts] = useState({ rejected: 0, duplicates: 0 });
  const [text, setText] = useState("");
  const [pins, setPins] = useState<string[]>(() => loadStringArray("pins"));
  const [activeLine, setActiveLine] = useState<string>(() => loadString("active"));
  const [ispId, setIspId] = useState<string>(() => loadString("isp") || "generic");
  const [stats, setStats] = useState<LocalStats>(loadStats);
  const [logs, setLogs] = useState<LogEntry[]>(loadLogs);
  const [msg, setMsg] = useState("");
  const [explain, setExplain] = useState("");
  const t = T[lang];
  const isp = ISP_PROFILES.find((p) => p.id === ispId) ?? { id: "generic", labelFa: "عمومی", labelEn: "Generic", waterfall: [...TRANSPORTS] };
  const active = bridges.find((b) => b.line === activeLine) ?? null;
  // Real local throughput samples only (written by a future native engine);
  // absent => honest no-data state, never a fabricated sparkline. State (not
  // memo) so Quick Wipe actually clears the displayed samples too.
  const [throughput, setThroughput] = useState<number[]>(() => loadNumberArray("throughput"));

  const log = useCallback((severity: Severity, message: string) => {
    setLogs((prev) => {
      const next = [...prev, { ts: Date.now(), severity, message }].slice(-200);
      save("logs", next);
      return next;
    });
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    save("lang", lang);
  }, [lang]);

  useEffect(() => {
    save("settings", settings);
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const dark = settings.theme === "dark" || (settings.theme === "system" && mq.matches);
      document.documentElement.classList.toggle("dark", dark);
      document.documentElement.style.colorScheme = dark ? "dark" : "light";
      document.documentElement.style.backgroundColor = dark ? "#020617" : "#f8fafc";
    };
    apply();
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [settings]);

  useEffect(() => { save("pins", pins); }, [pins]);
  useEffect(() => { save("active", activeLine); }, [activeLine]);
  useEffect(() => { save("isp", ispId); }, [ispId]);
  useEffect(() => { save("stats", stats); }, [stats]);

  useEffect(() => {
    let cancelled = false;
    getStatus()
      .then((st) => { if (!cancelled) setStatus(st); })
      .catch((e) => {
        if (cancelled) return;
        // Never swallow a native IPC failure silently or show a guessed
        // version: surface it and leave the version badge as "—".
        setStatus(null);
        const message = e instanceof Error ? e.message : String(e);
        log("ERROR", `native app_status failed: ${message}`);
        setMsg(`Native status unavailable: ${message}`);
      });
    const catalog = loadString("catalog");
    if (catalog.trim()) {
      parseBridges(catalog).then((r) => {
        if (cancelled) return;
        setBridges(r.accepted);
        setCounts({ rejected: r.rejected, duplicates: r.duplicates });
        // No phantom active bridge: drop a persisted selection that is no
        // longer in the catalog.
        setActiveLine((prev) => (r.accepted.some((b) => b.line === prev) ? prev : ""));
        log("INFO", `restored local catalog: ${r.accepted.length} syntax-valid, ${r.rejected} rejected, ${r.duplicates} duplicates`);
      }).catch((e) => { if (!cancelled) log("ERROR", `catalog restore failed: ${e instanceof Error ? e.message : String(e)}`); });
    } else {
      log("INFO", "AegisTor started with empty local catalog (no data)");
    }
    return () => { cancelled = true; };
  }, [log]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const parseSeq = useRef(0);
  const applyParse = useCallback(async (source: string, record = true) => {
    const seq = ++parseSeq.current;
    let r;
    try {
      r = await parseBridges(source);
    } catch (e) {
      if (seq !== parseSeq.current) return null; // superseded: stay silent
      const message = e instanceof Error ? e.message : String(e);
      log("ERROR", `Stage-1 validation failed: ${message}`);
      setMsg(`Stage-1 validation failed: ${message}`);
      return null;
    }
    if (seq !== parseSeq.current) return null; // superseded by a newer parse
    setBridges(r.accepted);
    setCounts({ rejected: r.rejected, duplicates: r.duplicates });
    setActiveLine((prev) => (r.accepted.some((b) => b.line === prev) ? prev : ""));
    setExplain(""); // explanation referred to the previous catalog
    save("catalog", r.accepted.map((b) => b.line).join("\n"));
    if (record) {
      setStats((s) => recordRun(s, r.accepted.map((b) => b.line), r.rejected, r.duplicates));
      log(r.rejected > 0 ? "WARN" : "INFO",
        `Stage-1 validation: ${r.accepted.length} accepted, ${r.rejected} rejected, ${r.duplicates} duplicates (syntax only, UNVERIFIED)`);
      if (r.duplicates > 0) log("WARN", `${r.duplicates} duplicate bridge line(s) dropped`);
    }
    return r;
  }, [log]);

  const smartConnect = useCallback(() => {
    if (!bridges.length) {
      setMsg(t.noBridges);
      log("WARN", "AI Smart Connect: local catalog empty — nothing to select");
      setTab("bridges");
      return;
    }
    const rank = (b: BridgeInfo) => {
      const wf = isp.waterfall.indexOf(b.transport);
      return b.score + (pins.includes(b.line) ? 0.05 : 0) + (wf >= 0 ? (isp.waterfall.length - wf) * 0.01 : 0);
    };
    const best = [...bridges].sort((a, b) => rank(b) - rank(a))[0];
    if (!best) return;
    setActiveLine(best.line);
    const wfIndex = isp.waterfall.indexOf(best.transport);
    const why = `${best.transport} ${best.host}:${best.port} — model score ${best.score.toFixed(3)}, ` +
      `waterfall rank ${wfIndex >= 0 ? `${wfIndex + 1}/${isp.waterfall.length}` : "not in profile"} for profile "${isp.id}"` +
      `${pins.includes(best.line) ? ", pinned by you" : ""}, local Stage-1 passes: ${stats.perLine[best.line] ?? 0}. ${best.explanation}`;
    setExplain(why);
    setMsg(t.selectedOnly);
    log("INFO", `AI Smart Connect selected ${best.transport} ${best.host}:${best.port} (local selection only, UNVERIFIED)`);
  }, [bridges, isp, pins, stats.perLine, t, log]);

  const tabs: { id: Tab; label: string; glyph: string }[] = [
    { id: "home", label: t.home, glyph: "⌂" }, { id: "ai", label: t.ai, glyph: "◈" },
    { id: "topology", label: t.topology, glyph: "⬡" }, { id: "bridges", label: t.bridges, glyph: "☰" },
    { id: "diagnostics", label: t.diagnostics, glyph: "✚" }, { id: "settings", label: t.settings, glyph: "⚙" },
  ];

  const ringState = !bridges.length ? "none" : active ? "selected" : "catalog";
  const ringColor = ringState === "none" ? "border-red-600 dark:border-red-400" : ringState === "selected" ? "border-amber-600 dark:border-amber-400" : "border-slate-500 dark:border-slate-400";
  const ringLabel = ringState === "none" ? t.noData : ringState === "selected" ? "SELECTED · UNVERIFIED" : `${bridges.length} · ${t.syntaxValid}`;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <header className="flex flex-wrap items-center gap-3 border-b border-slate-200 p-3 dark:border-slate-800">
        <button className={`${btn} hidden md:inline-block`} aria-label={t.collapse} aria-expanded={!collapsed} onClick={() => setCollapsed(!collapsed)}>☰</button>
        <h1 className="text-lg font-bold">{t.title}</h1>
        <span className={`${badge} ${inTauri ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-900 dark:text-emerald-100" : "bg-amber-100 text-amber-900 dark:bg-amber-900 dark:text-amber-100"}`}>
          {inTauri ? "Tauri native" : "PREVIEW — NO LIVE DATA"} v{status?.version ?? (inTauri ? "—" : APP_VERSION)}
        </span>
        <div className="ms-auto flex gap-2">
          <button className={btn} onClick={() => setPalette(true)}>{t.paletteHint}</button>
          <button className={btn} aria-label={lang === "fa" ? "Switch to English" : "تغییر به فارسی"} onClick={() => setLang(lang === "fa" ? "en" : "fa")}>{lang === "fa" ? "EN" : "فارسی"}</button>
        </div>
      </header>
      {!inTauri && <div className="bg-amber-100 px-4 py-2 text-sm text-amber-900 dark:bg-amber-900 dark:text-amber-100">{t.preview} {t.honest}</div>}
      {inTauri && <div className="bg-slate-100 px-4 py-2 text-sm dark:bg-slate-900">{t.honest}</div>}

      <div className="flex">
        <nav className={`sticky top-0 hidden h-screen shrink-0 flex-col gap-1 p-3 md:flex ${collapsed ? "w-16" : "w-60"}`} aria-label="modules">
          {tabs.map((x) => (
            <button key={x.id} onClick={() => setTab(x.id)} title={x.label}
              aria-current={tab === x.id ? "page" : undefined} aria-label={collapsed ? x.label : undefined}
              className={`rounded-lg px-3 py-2 text-start ${tab === x.id ? "bg-emerald-700 text-white" : "hover:bg-slate-200 dark:hover:bg-slate-800"}`}>
              <span aria-hidden>{x.glyph}</span>{!collapsed && <span className="ms-2">{x.label}</span>}
            </button>
          ))}
        </nav>

        <main className="min-w-0 flex-1 space-y-4 p-4 pb-28 md:pb-4">
          {msg && <div className="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-2 text-sm dark:border-emerald-800 dark:bg-emerald-950" role="status" aria-live="polite">{msg}</div>}

          {tab === "home" && (
            <>
              <section className={card}>
                <div className="flex flex-wrap items-center gap-5">
                  <div className={`flex h-28 w-28 shrink-0 flex-col items-center justify-center rounded-full border-8 text-center ${ringColor}`} role="img" aria-label={`protection state: ${ringLabel}`}>
                    <span className="text-2xl" aria-hidden>🛡</span>
                    <span className="px-1 text-[10px] font-bold" aria-hidden>{ringLabel}</span>
                  </div>
                  <div className="min-w-0 flex-1">
                    <button className="rounded-xl bg-emerald-700 px-6 py-3 font-bold text-white hover:bg-emerald-800" onClick={smartConnect}>{t.connect}</button>
                    <p className="mt-2 text-sm opacity-80">{t.selectedOnly}</p>
                    <p className="mt-1 text-sm">{t.catalog}: <b>{bridges.length}</b> {t.syntaxValid} · {counts.rejected} rejected · {counts.duplicates} duplicates</p>
                    <span className={`${badge} mt-2 inline-block bg-violet-100 text-violet-900 dark:bg-violet-900 dark:text-violet-100`}>
                      AI: local EWMA accept-rate {stats.ewmaAcceptRate === null ? "— (no local runs yet)" : stats.ewmaAcceptRate.toFixed(3)} · {stats.runs.length} local run(s) · offline
                    </span>
                  </div>
                </div>
                {explain && <p className="mt-3 rounded-lg bg-slate-100 p-3 text-sm dark:bg-slate-800"><b>{t.why}</b> <span dir="ltr">{explain}</span></p>}
              </section>

              <section className={card}>
                <h2 className="font-bold">{t.activeBridge}</h2>
                {active ? (
                  <p className="mt-1 break-all font-mono text-xs" dir="ltr">[{active.transport}] {active.host}:{active.port} — {active.verdict} · score {active.score.toFixed(3)}</p>
                ) : <p className="mt-1 text-sm opacity-80">{bridges.length ? t.noActive : t.noBridges}</p>}
              </section>

              <section className={card}>
                <h2 className="font-bold">{t.throughput}</h2>
                {throughput.length >= 2 ? (
                  <svg viewBox="0 0 100 30" className="mt-2 h-16 w-full" role="img" aria-label="throughput sparkline from local samples">
                    <polyline fill="none" stroke="currentColor" strokeWidth="1.5"
                      points={throughput.map((v, i) => `${(i / (throughput.length - 1)) * 100},${30 - (v / throughput.reduce((a, b) => Math.max(a, b), 1)) * 28}`).join(" ")} />
                  </svg>
                ) : <p className="mt-1 text-sm opacity-80">{t.throughputNone}</p>}
              </section>

              <section className={card}>
                <h2 className="font-bold">{t.ispProfile}</h2>
                <select className={`${input} mt-2`} aria-label={t.ispProfile} value={ispId} onChange={(e) => { setIspId(e.target.value); log("INFO", `ISP/anti-DPI profile set locally: ${e.target.value} (preset, UNVERIFIED)`); }}>
                  {ISP_PROFILES.map((p) => <option key={p.id} value={p.id}>{lang === "fa" ? p.labelFa : p.labelEn}</option>)}
                </select>
                <p className="mt-2 text-sm" dir="ltr">{t.waterfall}: {isp.waterfall.join(" → ")}</p>
                <p className="text-xs text-slate-600 dark:text-slate-400">Preset order stored on this device only — {t.unverified} against any real ISP.</p>
              </section>
            </>
          )}

          {tab === "ai" && <AiDashboard lang={lang} bridges={bridges} stats={stats} setStats={setStats} log={log} setMsg={setMsg} />}
          {tab === "topology" && <Topology lang={lang} active={active} settings={settings} ispWaterfall={isp.waterfall} />}
          {tab === "bridges" && (
            <BridgeExplorer lang={lang} bridges={bridges} counts={counts} text={text} setText={setText}
              pins={pins} setPins={setPins} activeLine={activeLine} setActiveLine={setActiveLine}
              applyParse={applyParse} log={log} setMsg={setMsg} />
          )}
          {tab === "diagnostics" && (
            <Diagnostics lang={lang} logs={logs} bridges={bridges} counts={counts} settings={settings}
              stats={stats} log={log} setMsg={setMsg} />
          )}
          {tab === "settings" && (
            <SettingsView lang={lang} setLang={setLang} settings={settings} setSettings={setSettings}
              log={log} setMsg={setMsg}
              onWipe={async () => {
                wipeLocal();
                setBridges([]); setCounts({ rejected: 0, duplicates: 0 }); setPins([]);
                setActiveLine(""); setStats(emptyStats()); setLogs([]); setText(""); setExplain("");
                setThroughput([]);
                setSettings({ ...DEFAULT_SETTINGS, mirrors: [] }); setLang("fa"); setIspId("generic");
                try {
                  const r = await wipeCache();
                  setMsg(`Quick wipe done (local only): ${r}`);
                  // Refresh native status so bridge_count/version are not stale.
                  setStatus(await getStatus().catch(() => null));
                } catch (e) {
                  const message = e instanceof Error ? e.message : String(e);
                  setMsg(`Local state wiped, but native wipe failed: ${message}`);
                }
              }} />
          )}
        </main>
      </div>

      <nav className="fixed inset-x-0 bottom-0 z-10 flex justify-around border-t border-slate-200 bg-white/95 py-1 dark:border-slate-800 dark:bg-slate-900/95 md:hidden" aria-label="modules mobile">
        {tabs.map((x) => (
          <button key={x.id} onClick={() => setTab(x.id)} title={x.label} aria-label={x.label}
              aria-current={tab === x.id ? "page" : undefined}
              className={`flex min-h-11 flex-col items-center justify-center rounded-lg px-2 py-2 text-[11px] ${tab === x.id ? "font-bold text-emerald-700 dark:text-emerald-400" : "text-slate-600 dark:text-slate-400"}`}>
            <span className="text-base" aria-hidden>{x.glyph}</span>{x.label.split(" ")[0]}
          </button>
        ))}
      </nav>

      {palette && (
        <CommandPalette tabs={tabs} placeholder={t.searchActions} onClose={() => setPalette(false)}
          actions={[
            { label: t.connect, run: () => { setTab("home"); smartConnect(); } },
            { label: lang === "fa" ? "Switch to English (LTR)" : "تغییر به فارسی (RTL)", run: () => setLang(lang === "fa" ? "en" : "fa") },
            { label: "Theme: dark / light / system → Settings", run: () => setTab("settings") },
          ]}
          onTab={(id) => setTab(id)} />
      )}
    </div>
  );
}

function AiDashboard(props: {
  lang: Lang; bridges: BridgeInfo[]; stats: LocalStats;
  setStats: (s: LocalStats) => void; log: (s: Severity, m: string) => void; setMsg: (m: string) => void;
}) {
  const { bridges, stats, log, setMsg } = props;
  const totalSamples = stats.hourly.reduce((a, h) => a + h.samples, 0);
  const transportCounts = TRANSPORTS.map((tr) => ({ tr, n: bridges.filter((b) => b.transport === tr).length }));
  const last = stats.runs[stats.runs.length - 1];
  const anomalies: string[] = [];
  if (last && last.accepted + last.rejected > 0 && last.rejected / (last.accepted + last.rejected) > 0.5)
    anomalies.push(`Last local run rejected ${last.rejected}/${last.accepted + last.rejected} lines (>50%) — check source format.`);
  if (last && last.duplicates > 0) anomalies.push(`Last local run contained ${last.duplicates} duplicate line(s).`);
  if (bridges.length > 0 && !bridges.some((b) => b.transport === "webtunnel" || b.transport === "snowflake"))
    anomalies.push("Catalog has no webtunnel/snowflake bridges (usually strongest vs DPI) — consider importing more transports.");
  if (bridges.length > 1 && new Set(bridges.map((b) => b.transport)).size === 1)
    anomalies.push(`All ${bridges.length} catalog bridges use one transport (${bridges[0]?.transport ?? "?"}) — single point of DPI failure.`);
  const maxHour = Math.max(1, ...stats.hourly.map((h) => h.samples));

  return (
    <>
      <section className={card}>
        <h2 className="font-bold">{props.lang === "fa" ? "سلامت پل‌ها (آمار محلی واقعی)" : "Bridge health (real local stats)"}</h2>
        <p className="text-sm opacity-80">Score = local model/prior; passes = times this line passed Stage-1 on this device. No Stage 2–4 evidence exists — health is UNVERIFIED for connectivity.</p>
        {bridges.length === 0 ? <p className="mt-2 text-sm">{props.lang === "fa" ? "داده‌ای نیست — کاتالوگ خالی است." : "No data — catalog is empty."}</p> : (
          <ul className="mt-2 space-y-1 font-mono text-xs" dir="ltr">
            {[...bridges].sort((a, b) => b.score - a.score).slice(0, 30).map((b) => (
              <li key={b.line} className="break-all rounded bg-slate-100 p-2 dark:bg-slate-800">
                [{b.transport}] {b.host}:{b.port} · score {b.score.toFixed(3)} · local Stage-1 passes {stats.perLine[b.line] ?? 0} · {b.explanation}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className={card}>
        <h2 className="font-bold">24h forecast {totalSamples === 0 && <span className={`${badge} bg-amber-100 text-amber-900 dark:bg-amber-900 dark:text-amber-100`}>UNVERIFIED — no local history</span>}</h2>
        <p className="text-sm opacity-80">
          {totalSamples === 0
            ? "No local validation history yet, so no forecast is shown (—% instead of invented numbers). Run Stage-1 validations to build local history."
            : `Based only on ${totalSamples} local Stage-1 sample(s) by hour-of-day (local clock). Syntax-accept rate, NOT connectivity — UNVERIFIED as a reachability forecast.`}
        </p>
        <div className="mt-3 grid grid-cols-6 gap-1 sm:grid-cols-12" dir="ltr">
          {stats.hourly.map((h, i) => (
            <div key={i} className="rounded bg-slate-100 p-1 text-center text-xs dark:bg-slate-800">
              {i}:00<br />{h.samples ? `${Math.round((h.ok / h.samples) * 100)}%` : "—%"}<br /><span className="text-slate-600 dark:text-slate-400">n={h.samples}</span>
            </div>
          ))}
        </div>
      </section>

      <section className={card}>
        <h2 className="font-bold">ISP / hour heatmap (local only)</h2>
        {totalSamples === 0 ? <p className="mt-1 text-sm opacity-80">Empty state: no local samples recorded. Nothing is uploaded; this heatmap can only ever reflect this device.</p> : (
          <div className="mt-2 flex items-end gap-0.5" dir="ltr" role="img" aria-label={`local samples per hour, total ${totalSamples}`}>
            {stats.hourly.map((h, i) => (
              <div key={i} aria-hidden title={`${i}:00 n=${h.samples}`} className="flex-1 rounded-t bg-emerald-500/70" style={{ height: `${4 + (h.samples / maxHour) * 56}px` }} />
            ))}
          </div>
        )}
        <h3 className="mt-4 font-semibold">Transport comparison (catalog counts)</h3>
        <ul className="mt-1 text-sm" dir="ltr">
          {transportCounts.map(({ tr, n }) => <li key={tr}>{tr}: {n}{bridges.length ? ` (${Math.round((n / bridges.length) * 100)}%)` : ""}</li>)}
        </ul>
      </section>

      <section className={card}>
        <h2 className="font-bold">Anomaly alerts (derived from local data)</h2>
        {anomalies.length === 0
          ? <p className="mt-1 text-sm opacity-80">No anomalies derivable from current local data{bridges.length === 0 ? " (catalog empty)" : ""}.</p>
          : <ul className="mt-1 list-disc space-y-1 ps-5 text-sm">{anomalies.map((a) => <li key={a}>{a}</li>)}</ul>}
        <div className="mt-3 flex flex-wrap gap-2">
          <button className={btn} onClick={() => { const s = retrain(stats); props.setStats(s); log("HEAL", `local model retrained from ${stats.runs.length} run(s); EWMA=${s.ewmaAcceptRate?.toFixed(3) ?? "—"}`); setMsg("Local model retrained from recorded runs (offline)."); }}>Retrain (local)</button>
          <button className={btn} onClick={() => { props.setStats(emptyStats()); log("WARN", "local AI stats reset by user"); setMsg("Local AI stats reset."); }}>Reset stats</button>
          <button className={btn} onClick={async () => {
            try {
              const payload = JSON.stringify({ exported_at: new Date().toISOString(), note: "local Stage-1 stats only; no connectivity evidence", stats }, null, 2);
              const ok = await copyText(payload);
              if (!ok) downloadText("aegistor-stats.json", payload);
              log("INFO", `AI stats exported locally (${ok ? "clipboard" : "download"})`);
              setMsg(ok ? "Stats copied to clipboard." : "Stats downloaded as aegistor-stats.json.");
            } catch (e) {
              const message = e instanceof Error ? e.message : String(e);
              log("ERROR", `AI stats export failed: ${message}`);
              setMsg(`Stats export failed: ${message}`);
            }
          }}>Export stats</button>
        </div>
      </section>
    </>
  );
}

function Topology(props: { lang: Lang; active: BridgeInfo | null; settings: Settings; ispWaterfall: string[] }) {
  const nodes: { label: string; detail: string; state: "ok" | "warn" | "unknown" }[] = [
    { label: "Device", detail: "this device", state: "ok" },
    { label: "Local Proxy / TUN", detail: "SOCKS5/HTTP proxy hook — UNVERIFIED in this build", state: "unknown" },
    { label: "Anti-DPI", detail: `fragmentation ${props.settings.fragEnabled ? `on (${props.settings.fragSplitBytes}B/${props.settings.fragDelayMs}ms)` : "off"} · TLS profile ${props.settings.tlsProfile} · waterfall ${props.ispWaterfall.join(" → ")}`, state: "warn" },
    { label: "Pluggable Transport", detail: props.active ? props.active.transport : "none selected", state: props.active ? "warn" : "unknown" },
    { label: "Tor Bridge", detail: props.active ? `${props.active.host}:${props.active.port} — ${props.active.verdict}` : "none selected (catalog empty or no Smart Connect yet)", state: props.active ? "warn" : "unknown" },
    { label: "Guard → Middle → Exit", detail: "schematic only — middle/exit hops UNVERIFIED without a live circuit", state: "unknown" },
    { label: "Target", detail: "no live circuit; latency — (not measured, not invented)", state: "unknown" },
  ];
  const dot = { ok: "bg-emerald-500", warn: "bg-amber-400", unknown: "bg-slate-400" };
  return (
    <section className={card}>
      <h2 className="font-bold">{props.lang === "fa" ? "توپولوژی شبکه (شماتیک صادقانه)" : "Network Topology (honest schematic)"}</h2>
      <p className="text-sm opacity-80">No invented latencies. A hop is shown as known only when local state proves it; circuit hops stay UNVERIFIED until Stage-4 evidence exists.</p>
      <ol className="mt-3 space-y-0" dir="ltr">
        {nodes.map((n, i) => (
          <li key={n.label}>
            <div className="flex items-start gap-3 rounded-xl border border-slate-200 p-3 dark:border-slate-800">
              <span className={`mt-1 h-3 w-3 shrink-0 rounded-full ${dot[n.state]}`} aria-hidden />
              <div className="min-w-0"><b>{n.label}</b><p className="break-words text-sm opacity-80">{n.detail}</p></div>
            </div>
            {i < nodes.length - 1 && <div className="ms-6 h-4 border-s-2 border-dashed border-slate-300 dark:border-slate-700" aria-hidden />}
          </li>
        ))}
      </ol>
    </section>
  );
}

function CommandPalette(props: {
  tabs: { id: Tab; label: string }[]; placeholder: string;
  actions: { label: string; run: () => void }[];
  onTab: (t: Tab) => void; onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [index, setIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    inputRef.current?.focus();
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") props.onClose(); };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      previouslyFocused?.focus?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const items = useMemo(() => [
    ...props.tabs.map((x) => ({ label: x.label, run: () => props.onTab(x.id) })),
    ...props.actions,
  ].filter((i) => i.label.toLowerCase().includes(query.toLowerCase())), [props, query]);
  const choose = (i: number) => { const item = items[i]; if (item) { item.run(); props.onClose(); } };
  const dialogRef = useRef<HTMLDivElement>(null);
  // aria-modal must be real: trap Tab inside the dialog.
  const trapTab = (e: ReactKeyboardEvent) => {
    if (e.key !== "Tab") return;
    const focusable = dialogRef.current?.querySelectorAll<HTMLElement>("input, button:not([disabled])");
    if (!focusable?.length) return;
    const first = focusable[0] as HTMLElement;
    const last = focusable[focusable.length - 1] as HTMLElement;
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  };
  return (
    <div className="fixed inset-0 z-20 flex items-start justify-center bg-black/50 p-4 pt-20" role="dialog" aria-modal="true" aria-label={props.placeholder} onClick={props.onClose} onKeyDown={trapTab}>
      <div ref={dialogRef} className="w-full max-w-lg rounded-2xl bg-white p-3 shadow-xl dark:bg-slate-900" onClick={(e) => e.stopPropagation()}>
        <input ref={inputRef} className={`${input} w-full`} aria-label={props.placeholder} placeholder={props.placeholder} value={query}
          role="combobox" aria-expanded="true" aria-controls="aegistor-palette-list"
          aria-activedescendant={items[index] ? `aegistor-palette-item-${index}` : undefined}
          onChange={(e) => { setQuery(e.target.value); setIndex(0); }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); setIndex((i) => Math.min(i + 1, items.length - 1)); }
            else if (e.key === "ArrowUp") { e.preventDefault(); setIndex((i) => Math.max(i - 1, 0)); }
            else if (e.key === "Enter") choose(index);
            else if (e.key === "Escape") props.onClose();
          }} />
        <ul className="mt-2 max-h-72 overflow-auto" role="listbox" id="aegistor-palette-list" aria-label={props.placeholder}>
          {items.map((item, i) => (
            <li key={item.label} role="option" id={`aegistor-palette-item-${i}`} aria-selected={i === index}>
              <button className={`w-full rounded-lg px-3 py-2 text-start text-sm ${i === index ? "bg-emerald-700 text-white" : "hover:bg-slate-100 dark:hover:bg-slate-800"}`}
                onMouseEnter={() => setIndex(i)} onClick={() => choose(i)}>{item.label}</button>
            </li>
          ))}
          {items.length === 0 && <li className="px-3 py-2 text-sm text-slate-600 dark:text-slate-400">—</li>}
        </ul>
      </div>
    </div>
  );
}

function BridgeExplorer(props: {
  lang: Lang; bridges: BridgeInfo[]; counts: { rejected: number; duplicates: number };
  text: string; setText: (s: string) => void;
  pins: string[]; setPins: (p: string[]) => void;
  activeLine: string; setActiveLine: (s: string) => void;
  applyParse: (source: string, record?: boolean) => Promise<{ accepted: BridgeInfo[]; rejected: number; duplicates: number } | null>;
  log: (s: Severity, m: string) => void; setMsg: (m: string) => void;
}) {
  const { bridges, counts, text, setText, pins, setPins, log, setMsg } = props;
  const [search, setSearch] = useState("");
  const [transport, setTransport] = useState("all");
  const [sort, setSort] = useState<"score" | "transport" | "host" | "pinned">("score");
  const [batch, setBatch] = useState<{ done: number; total: number; accepted: number; rejected: number; duplicates: number } | null>(null);
  const [qrOut, setQrOut] = useState("");
  const [qrIn, setQrIn] = useState("");
  const [busy, setBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);

  const visible = useMemo(() => {
    const q = search.toLowerCase();
    const list = bridges.filter((b) =>
      (transport === "all" || b.transport === transport) &&
      (!q || b.line.toLowerCase().includes(q) || b.host.toLowerCase().includes(q)));
    const by: Record<string, (a: BridgeInfo, b: BridgeInfo) => number> = {
      score: (a, b) => b.score - a.score,
      transport: (a, b) => a.transport.localeCompare(b.transport) || b.score - a.score,
      host: (a, b) => a.host.localeCompare(b.host),
      pinned: (a, b) => Number(pins.includes(b.line)) - Number(pins.includes(a.line)) || b.score - a.score,
    };
    return [...list].sort(by[sort]);
  }, [bridges, search, transport, sort, pins]);

  async function batchTest() {
    if (busy) return;
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (!lines.length) { setMsg("Nothing to test — paste bridge lines first."); return; }
    // Enforce the same caps up front: chunked parses would each pass while
    // the authoritative full parse rejects, wasting the whole batch run.
    const bytes = new TextEncoder().encode(text).length;
    if (bytes > MAX_INPUT_BYTES || lines.length > MAX_INPUT_LINES) {
      setMsg(`Input too large: ${bytes} bytes / ${lines.length} lines (limits ${MAX_INPUT_BYTES} bytes / ${MAX_INPUT_LINES} lines).`);
      log("WARN", `batch Stage-1 test refused: input exceeds caps (${bytes} bytes, ${lines.length} lines)`);
      return;
    }
    setBusy(true);
    try {
      let accepted = 0, rejected = 0, duplicates = 0;
      const chunk = 50;
      for (let i = 0; i < lines.length; i += chunk) {
        if (!mountedRef.current) return; // tab switched away: stop work
        const r = await parseBridges(lines.slice(i, i + chunk).join("\n"));
        accepted += r.accepted.length; rejected += r.rejected; duplicates += r.duplicates;
        if (mountedRef.current) {
          setBatch({ done: Math.min(i + chunk, lines.length), total: lines.length, accepted, rejected, duplicates });
        }
        await new Promise((res) => setTimeout(res, 0)); // let progress paint
      }
      const full = await props.applyParse(text); // authoritative full-list parse + record run
      if (full) {
        // Report the full-list counts, not chunk sums: duplicates spanning
        // chunk boundaries are invisible to per-chunk parses.
        if (mountedRef.current) {
          setBatch({ done: lines.length, total: lines.length, accepted: full.accepted.length, rejected: full.rejected, duplicates: full.duplicates });
        }
        log("INFO", `batch Stage-1 test finished: ${full.accepted.length} accepted, ${full.rejected} rejected, ${full.duplicates} duplicates across ${lines.length} lines (syntax only)`);
      }
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      log("ERROR", `batch Stage-1 test failed: ${message}`);
      setMsg(`Batch test failed: ${message}`);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  }

  async function doExport(format: string) {
    const source = bridges.map((b) => b.line).join("\n") || text;
    try {
      const r = await exportBridges(source, format);
      const copied = r.text ? await copyText(r.text) : false;
      if (r.text && !copied) downloadText(`aegistor-${format}.txt`, r.text);
      const note = `${format}: ${r.delivered} delivered, ${r.skipped} skipped (unsupported)${r.text ? (copied ? " — copied to clipboard" : " — downloaded (clipboard unavailable)") : ""}`;
      setMsg(note);
      log(r.skipped ? "WARN" : "INFO", `export ${note}`);
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      log("ERROR", `export ${format} failed: ${message}`);
      setMsg(`Export failed: ${message}`);
    }
  }

  return (
    <>
      <section className={card}>
        <h2 className="font-bold">{props.lang === "fa" ? "کاوشگر پل‌ها" : "Bridge Explorer"}</h2>
        <p className="text-sm opacity-80">Paste or import bridge lines (e.g. from bridge/ outputs). Stage-1 = syntax validation only — never VERIFIED without Stage-4 data transfer.</p>
        <textarea aria-label="bridge lines input" className="mt-2 h-36 w-full rounded-lg border border-slate-300 bg-transparent p-2 font-mono text-xs dark:border-slate-700" dir="ltr"
          placeholder="obfs4 1.2.3.4:443 FINGERPRINT cert=... iat-mode=0" value={text} onChange={(e) => setText(e.target.value)} />
        <input ref={fileRef} type="file" accept=".txt,text/plain" className="hidden" aria-label="import bridge file"
          onChange={async (e) => {
            const f = e.target.files?.[0];
            e.target.value = ""; // allow re-importing the same file
            if (!f) return;
            if (f.size > 4 * 1024 * 1024) {
              setMsg(`File too large: ${f.size} bytes (limit 4194304).`);
              log("WARN", `import rejected: file exceeds 4 MiB cap (${f.size} bytes)`);
              return;
            }
            try {
              const content = await f.text();
              setText(content);
              log("INFO", `imported local file (${content.length} chars) — not uploaded anywhere`);
            } catch (err) {
              const message = err instanceof Error ? err.message : String(err);
              log("ERROR", `file import failed: ${message}`);
              setMsg(`File import failed: ${message}`);
            }
          }} />
        <div className="mt-2 flex flex-wrap gap-2">
          <button className={btnPrimary} disabled={busy} onClick={() => void props.applyParse(text)}>Stage-1 validate</button>
          <button className={btn} disabled={busy} onClick={() => void batchTest()}>{busy ? "Testing…" : "Batch Stage-1 test"}</button>
          <button className={btn} onClick={() => fileRef.current?.click()}>Import .txt</button>
          <button className={btn} onClick={() => doExport("orbot")}>Copy for Orbot / Tor Browser</button>
          <button className={btn} onClick={() => doExport("torrc")}>Copy torrc</button>
          <button className={btn} onClick={() => doExport("plain")}>Copy plain</button>
        </div>
        {batch && (
          <div className="mt-3" dir="ltr">
            <div className="h-2 rounded bg-slate-200 dark:bg-slate-800" role="progressbar"
              aria-label="batch progress" aria-valuemin={0} aria-valuemax={batch.total} aria-valuenow={batch.done}>
              <div className="h-2 rounded bg-emerald-500 transition-all" style={{ width: `${(batch.done / Math.max(1, batch.total)) * 100}%` }} />
            </div>
            <p className="mt-1 text-sm">batch {batch.done}/{batch.total} lines · accepted {batch.accepted} · rejected {batch.rejected} · duplicates {batch.duplicates}</p>
          </div>
        )}
        <p className="mt-2 text-sm" dir="ltr">accepted: {bridges.length} · rejected: {counts.rejected} · duplicates: {counts.duplicates}</p>
      </section>

      <section className={card}>
        <div className="flex flex-wrap gap-2">
          <input className={input} aria-label="search bridges" placeholder="search host / line…" value={search} onChange={(e) => setSearch(e.target.value)} />
          <select className={input} value={transport} onChange={(e) => setTransport(e.target.value)} aria-label="transport filter">
            <option value="all">all transports</option>
            {TRANSPORTS.map((tr) => <option key={tr} value={tr}>{tr}</option>)}
          </select>
          <select className={input} value={sort} onChange={(e) => setSort(e.target.value as typeof sort)} aria-label="sort">
            <option value="score">sort: score</option><option value="pinned">sort: pinned first</option>
            <option value="transport">sort: transport</option><option value="host">sort: host</option>
          </select>
          <span className="self-center text-sm text-slate-600 dark:text-slate-400">{visible.length}/{bridges.length} shown</span>
        </div>
        {visible.length === 0
          ? <p className="mt-3 text-sm opacity-80">{bridges.length ? "No bridges match the current search/filter." : "Catalog empty — paste bridge lines above and run Stage-1 validate."}</p>
          : (
            <ul className="mt-3 space-y-1 font-mono text-xs" dir="ltr">
              {visible.slice(0, 100).map((b) => {
                const pinned = pins.includes(b.line);
                return (
                  <li key={b.line} className="flex items-start gap-2 break-all rounded bg-slate-100 p-2 dark:bg-slate-800">
                    <button className="shrink-0" aria-label={pinned ? "unpin" : "pin/favorite"} aria-pressed={pinned} title="pin/favorite (local)"
                      onClick={() => setPins(pinned ? pins.filter((p) => p !== b.line) : [...pins, b.line])}>{pinned ? "★" : "☆"}</button>
                    <span className="min-w-0 flex-1">
                      [{b.transport}] {b.host}:{b.port} — {b.verdict} · score {b.score.toFixed(3)} · {b.explanation}
                      {props.activeLine === b.line && <b className="text-amber-800 dark:text-amber-300"> · ACTIVE (local selection)</b>}
                    </span>
                    <button className="shrink-0 underline" onClick={() => { props.setActiveLine(b.line); log("INFO", `active bridge set manually: ${b.transport} ${b.host}:${b.port} (UNVERIFIED)`); }}>activate</button>
                    <button className="shrink-0 underline" onClick={async () => setMsg(await copyText(b.line) ? "Bridge line copied." : "Clipboard unavailable.")}>copy</button>
                  </li>
                );
              })}
            </ul>
          )}
        {visible.length > 100 && <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">Showing first 100 of {visible.length} — refine search/filter.</p>}
      </section>

      <section className={card}>
        <h2 className="font-bold">QR share (chunked payload text)</h2>
        <p className="text-sm opacity-80">Checksummed, base64-armoured AEGISTOR-BUNDLE-v1 split into copyable single-line chunks. Camera QR scanning is UNVERIFIED / not implemented — paste chunks to import.</p>
        <div className="mt-2 flex flex-wrap gap-2">
          <button className={btn} disabled={!bridges.length} onClick={async () => {
            try {
              const chunks = await qrEncode(bridges.map((b) => b.line));
              if (!mountedRef.current) return;
              setQrOut(chunks.join("\n"));
              log("INFO", `QR payload encoded locally: ${bridges.length} bridges in ${chunks.length} chunk(s)`);
            } catch (e) {
              const message = e instanceof Error ? e.message : String(e);
              log("ERROR", `QR encode failed: ${message}`);
              setMsg(`QR encode failed: ${message}`);
            }
          }}>Encode catalog to chunks</button>
          <button className={btn} disabled={!qrOut} onClick={async () => setMsg(await copyText(qrOut) ? "QR chunks copied." : "Clipboard unavailable.")}>Copy chunks</button>
        </div>
        {qrOut && <textarea aria-label="QR chunks output" className="mt-2 h-28 w-full rounded-lg border border-slate-300 bg-transparent p-2 font-mono text-xs dark:border-slate-700" dir="ltr" readOnly value={qrOut} />}
        <textarea aria-label="QR chunks import" className="mt-2 h-24 w-full rounded-lg border border-slate-300 bg-transparent p-2 font-mono text-xs dark:border-slate-700" dir="ltr"
          placeholder="Paste AEGISTOR-QR chunks here to import…" value={qrIn} onChange={(e) => setQrIn(e.target.value)} />
        <button className={`${btn} mt-2`} disabled={!qrIn.trim()} onClick={async () => {
          try {
            const lines = await qrDecode(qrIn);
            setText(lines.join("\n"));
            const parsed = await props.applyParse(lines.join("\n"));
            if (!parsed) return;
            setMsg(`QR import: ${lines.length} line(s) decoded and Stage-1 validated.`);
            log("HEAL", `QR payload imported: ${lines.length} lines, checksum OK`);
          } catch (e) {
            setMsg(`QR import failed: ${String(e instanceof Error ? e.message : e)}`);
            log("ERROR", `QR import failed: ${String(e instanceof Error ? e.message : e)}`);
          }
        }}>Import chunks</button>
      </section>
    </>
  );
}

function Diagnostics(props: {
  lang: Lang; logs: LogEntry[]; bridges: BridgeInfo[];
  counts: { rejected: number; duplicates: number }; settings: Settings; stats: LocalStats;
  log: (s: Severity, m: string) => void; setMsg: (m: string) => void;
}) {
  const [filter, setFilter] = useState<"ALL" | Severity>("ALL");
  const [wizard, setWizard] = useState<{ step: string; result: string; ok: boolean | null }[]>([]);
  const [running, setRunning] = useState(false);
  const shown = props.logs.filter((l) => filter === "ALL" || l.severity === filter);
  const color: Record<Severity, string> = { INFO: "text-sky-700 dark:text-sky-400", WARN: "text-amber-800 dark:text-amber-400", ERROR: "text-red-700 dark:text-red-400", HEAL: "text-emerald-700 dark:text-emerald-400" };

  async function runWizard() {
    setRunning(true);
    const steps: { step: string; result: string; ok: boolean | null }[] = [];
    const push = (step: string, result: string, ok: boolean | null) => { steps.push({ step, result, ok }); setWizard([...steps]); };
    push("Local catalog", props.bridges.length ? `${props.bridges.length} syntax-valid bridge(s) present` : "catalog empty — import bridge lines first", props.bridges.length > 0);
    push("Stage-1 integrity", `rejected ${props.counts.rejected}, duplicates ${props.counts.duplicates} in last parse`, props.counts.rejected === 0);
    const now = new Date();
    push("Clock check", `local clock ${now.toISOString()} — skew vs a trusted reference is UNVERIFIED (no reference contacted; nothing leaves this device)`, null);
    let storageOk = false;
    try { localStorage.setItem("aegistor-probe", "1"); localStorage.removeItem("aegistor-probe"); storageOk = true; } catch { storageOk = false; }
    push("Local storage", storageOk ? "writable (settings/catalog persist on-device)" : "NOT writable — state will not persist", storageOk);
    push("Anti-DPI settings sanity",
      `fragmentation ${props.settings.fragEnabled ? `on ${props.settings.fragSplitBytes}B/${props.settings.fragDelayMs}ms` : "off"}, TLS ${props.settings.tlsProfile}, kill-switch ${props.settings.killSwitch ? "on" : "OFF"}, DoH ${props.settings.dohUrl || "not set"}, DoT ${props.settings.dotHost || "not set"}`,
      props.settings.killSwitch);
    push("DNS leak check", "UNVERIFIED / not run — requires native resolver observation; no result is claimed", null);
    push("WebRTC leak check", "UNVERIFIED / not run — no peer-connection probe is performed in this build", null);
    push("Stage 2–4 connectivity", "UNVERIFIED — no live Tor circuit in this build; no bridge is VERIFIED", null);
    props.log("HEAL", `Auto-Diagnose finished: ${steps.filter((s) => s.ok).length} ok, ${steps.filter((s) => s.ok === false).length} problem(s), ${steps.filter((s) => s.ok === null).length} unverified`);
    setRunning(false);
    props.setMsg("Auto-Diagnose finished — see step results (UNVERIFIED items are not claimed as passed).");
  }

  // Log messages can contain host:port of the selected bridge; the bundle
  // claims to be sanitized, so redact hosts, fingerprints and cert material.
  const redact = (message: string): string => message
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, "[host]")
    .replace(/\[[0-9a-fA-F:]+\](?::\d+)?/g, "[host]")
    .replace(/\b[0-9a-fA-F]{40}\b/g, "[fingerprint]")
    .replace(/cert=\S+/g, "cert=[redacted]");

  function bundle(): string {
    // Sanitized: counts/transports/settings shape only — no bridge lines,
    // hosts, fingerprints, mirrors or DoH/DoT endpoints leave in this bundle.
    return JSON.stringify({
      kind: "aegistor-diagnostic-bundle", generated_at: new Date().toISOString(),
      runtime: inTauri ? "tauri" : "preview", note: "sanitized; no bridge lines/hosts/secrets; VERIFIED requires Stage-4 evidence (none claimed)",
      catalog: { syntax_valid: props.bridges.length, rejected: props.counts.rejected, duplicates: props.counts.duplicates,
        transports: Object.fromEntries(TRANSPORTS.map((tr) => [tr, props.bridges.filter((b) => b.transport === tr).length])) },
      stats: { runs: props.stats.runs.length, ewma_accept_rate: props.stats.ewmaAcceptRate },
      settings: { theme: props.settings.theme, frag: props.settings.fragEnabled, tls: props.settings.tlsProfile,
        kill_switch: props.settings.killSwitch, doh_set: Boolean(props.settings.dohUrl), dot_set: Boolean(props.settings.dotHost),
        mirrors: props.settings.mirrors.length },
      logs: props.logs.slice(-50).map((l) => ({ ts: new Date(l.ts).toISOString(), severity: l.severity, message: redact(l.message) })),
    }, null, 2);
  }

  return (
    <>
      <section className={card}>
        <h2 className="font-bold">{props.lang === "fa" ? "تشخیص و لاگ خطا" : "Diagnostics & Error Log"}</h2>
        <p className="text-sm opacity-80">Log stream generated from real local actions only. No bridge is probed from this view.</p>
        <div className="mt-2 flex flex-wrap gap-2">
          {(["ALL", "INFO", "WARN", "ERROR", "HEAL"] as const).map((s) => (
            <button key={s} className={filter === s ? btnOn : btn} onClick={() => setFilter(s)}>{s}</button>
          ))}
          <button className={btnPrimary} disabled={running} onClick={runWizard}>Auto-Diagnose &amp; Repair</button>
          <button className={btn} onClick={async () => { const ok = await copyText(bundle()); props.setMsg(ok ? "Sanitized diagnostic bundle copied." : "Clipboard unavailable — use download."); props.log("INFO", "sanitized diagnostic bundle copied"); }}>Copy diagnostic bundle</button>
          <button className={btn} onClick={() => { downloadText("aegistor-diagnostics.json", bundle()); props.log("INFO", "sanitized diagnostic bundle downloaded"); }}>Download bundle</button>
        </div>
        {wizard.length > 0 && (
          <ol className="mt-3 space-y-1 text-sm">
            {wizard.map((w) => (
              <li key={w.step} className="rounded bg-slate-100 p-2 dark:bg-slate-800">
                <b>{w.ok === null ? "◐ UNVERIFIED" : w.ok ? "✓" : "✗"} {w.step}</b> — {w.result}
              </li>
            ))}
          </ol>
        )}
      </section>
      <section className={card}>
        <h3 className="font-semibold">Log ({shown.length}/{props.logs.length})</h3>
        {shown.length === 0 ? <p className="mt-1 text-sm opacity-80">No log entries for this severity yet — entries appear as you use the app.</p> : (
          <ul className="mt-2 max-h-96 space-y-1 overflow-auto font-mono text-xs" dir="ltr">
            {[...shown].reverse().map((l, i) => (
              <li key={`${l.ts}-${i}`}><span className="text-slate-600 dark:text-slate-400">{new Date(l.ts).toLocaleTimeString()}</span>{" "}
                <b className={color[l.severity]}>[{l.severity}]</b> {l.message}</li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}

function SettingsView(props: {
  lang: Lang; setLang: (l: Lang) => void; settings: Settings;
  setSettings: (s: Settings) => void; log: (s: Severity, m: string) => void;
  setMsg: (m: string) => void; onWipe: () => Promise<void>;
}) {
  const s = props.settings;
  const set = (patch: Partial<Settings>) => props.setSettings({ ...s, ...patch });
  const [mirror, setMirror] = useState("");
  const row = "mt-3 flex flex-wrap items-center gap-3";
  return (
    <section className={card}>
      <h2 className="font-bold">{props.lang === "fa" ? "تنظیمات و ضد DPI" : "Settings & Anti-DPI"}</h2>
      <p className="text-sm opacity-80">All settings are stored locally on this device only and take effect instantly in the UI; native engine enforcement is UNVERIFIED in this build.</p>

      <div className={row}><span className="w-48">Theme</span>
        {(["dark", "light", "system"] as const).map((m) => (
          <button key={m} className={s.theme === m ? btnOn : btn} aria-pressed={s.theme === m} onClick={() => set({ theme: m })}>{m}{m === "system" ? " (OS sync)" : ""}</button>
        ))}
      </div>
      <div className={row}><span className="w-48">Language / زبان</span>
        <button className={props.lang === "fa" ? btnOn : btn} aria-pressed={props.lang === "fa"} onClick={() => props.setLang("fa")}>فارسی (RTL)</button>
        <button className={props.lang === "en" ? btnOn : btn} aria-pressed={props.lang === "en"} onClick={() => props.setLang("en")}>English (LTR)</button>
      </div>

      <div className={row}>
        <label className="flex items-center gap-2"><input type="checkbox" checked={s.fragEnabled} onChange={(e) => set({ fragEnabled: e.target.checked })} /> TLS ClientHello fragmentation</label>
        <label className="text-sm">split bytes <input className={`${input} w-20`} type="number" min={1} max={1500} value={s.fragSplitBytes}
          onChange={(e) => set({ fragSplitBytes: Math.min(1500, Math.max(1, Number(e.target.value) || 1)) })} /></label>
        <label className="text-sm">delay ms <input className={`${input} w-20`} type="number" min={0} max={1000} value={s.fragDelayMs}
          onChange={(e) => set({ fragDelayMs: Math.min(1000, Math.max(0, Number(e.target.value) || 0)) })} /></label>
      </div>
      <div className={row}><span className="w-48">TLS profile</span>
        <select className={input} aria-label="TLS profile" value={s.tlsProfile} onChange={(e) => set({ tlsProfile: e.target.value as Settings["tlsProfile"] })}>
          <option value="chrome">Chrome</option><option value="firefox">Firefox</option>
          <option value="safari">Safari</option><option value="randomized">Randomized</option>
        </select>
      </div>
      <div className={row}><span className="w-48">DoH URL</span>
        <input className={`${input} min-w-64 flex-1`} dir="ltr" aria-label="DoH URL" aria-invalid={s.dohUrl !== "" && !isHttpsUrl(s.dohUrl)} placeholder="https://…/dns-query (empty = system)" value={s.dohUrl} onChange={(e) => set({ dohUrl: e.target.value })} />{s.dohUrl !== "" && !isHttpsUrl(s.dohUrl) && <span className="text-sm text-red-700 dark:text-red-400">DoH URL must be a valid https:// URL (stored locally only, not contacted)</span>}</div>
      <div className={row}><span className="w-48">DoT host</span>
        <input className={`${input} min-w-64 flex-1`} dir="ltr" aria-label="DoT host" aria-invalid={s.dotHost !== "" && !/^[A-Za-z0-9.-]+(?::\d{1,5})?$/.test(s.dotHost)} placeholder="dns.example:853 (empty = system)" value={s.dotHost} onChange={(e) => set({ dotHost: e.target.value })} />{s.dotHost !== "" && !/^[A-Za-z0-9.-]+(?::\d{1,5})?$/.test(s.dotHost) && <span className="text-sm text-red-700 dark:text-red-400">DoT host must be hostname or hostname:port (stored locally only, not contacted)</span>}</div>

      <div className={row}>
        <label className="flex items-center gap-2"><input type="checkbox" checked={s.killSwitch} onChange={(e) => set({ killSwitch: e.target.checked })} /> Kill-switch</label>
        <label className="text-sm">failover sensitivity {s.failoverSensitivity.toFixed(2)}
          <input className="ms-2 align-middle" type="range" min={0} max={1} step={0.05} value={s.failoverSensitivity}
            onChange={(e) => set({ failoverSensitivity: Number(e.target.value) })} /></label>
      </div>
      <div className={row}>
        <label className="flex items-center gap-2"><input type="checkbox" checked={s.batterySaver} onChange={(e) => set({ batterySaver: e.target.checked })} /> Battery saver</label>
        <label className="text-sm">probe budget /hour <input className={`${input} w-20`} type="number" min={0} max={10000} value={s.probeBudgetPerHour}
          onChange={(e) => set({ probeBudgetPerHour: Math.min(10000, Math.max(0, Number(e.target.value) || 0)) })} /></label>
        <label className="text-sm">update cadence (h) <input className={`${input} w-20`} type="number" min={1} max={168} value={s.updateCadenceHours}
          onChange={(e) => set({ updateCadenceHours: Math.min(168, Math.max(1, Number(e.target.value) || 1)) })} /></label>
      </div>

      <div className="mt-4">
        <h3 className="font-semibold">Custom mirrors (local list)</h3>
        <div className="mt-1 flex gap-2">
          <input className={`${input} flex-1`} dir="ltr" aria-label="custom mirror URL" placeholder="https://mirror.example/bridge/" value={mirror} onChange={(e) => setMirror(e.target.value)} />
          <button className={btn} disabled={!mirror.trim()} onClick={() => { const m = mirror.trim(); if (!isHttpsUrl(m)) { props.setMsg("Mirror must be a valid https:// URL — not added."); return; } if (s.mirrors.includes(m)) { props.setMsg("Mirror already in the local list."); return; } if (s.mirrors.length >= 100) { props.setMsg("Mirror list is full (100)."); return; } set({ mirrors: [...s.mirrors, m] }); setMirror(""); props.log("INFO", "custom mirror added locally"); }}>Add</button>
        </div>
        {s.mirrors.length === 0 ? <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">No custom mirrors — none are contacted automatically.</p> : (
          <ul className="mt-1 space-y-1 text-sm" dir="ltr">
            {s.mirrors.map((m) => (
              <li key={m} className="flex items-center gap-2"><span className="break-all">{m}</span>
                <button className="underline" onClick={() => set({ mirrors: s.mirrors.filter((x) => x !== m) })}>remove</button></li>
            ))}
          </ul>
        )}
      </div>

      <button className="mt-6 rounded-lg bg-red-600 px-4 py-2 font-semibold text-white hover:bg-red-700" onClick={props.onWipe}>
        {props.lang === "fa" ? "پاک‌سازی سریع (کاتالوگ، آمار، لاگ، تنظیمات محلی)" : "Quick wipe (catalog, stats, logs, local settings)"}
      </button>
      <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">Wipes on-device state only. There is no telemetry to delete server-side because none is sent.</p>
    </section>
  );
}
