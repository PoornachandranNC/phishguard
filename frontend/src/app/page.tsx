"use client";

import { useState, useRef, useCallback, useEffect } from "react";
import { PredictionResult, ScanHistoryItem } from "@/types/prediction";
import ResultCard from "@/components/ResultCard";
import AnalysisSummary from "@/components/AnalysisSummary";
import ShapChart from "@/components/ShapChart";
import BulkChecker from "@/components/BulkChecker";
import ScanHistory from "@/components/ScanHistory";
import AnalyticsDashboard from "@/components/AnalyticsDashboard";
import PwaManager from "@/components/PwaManager";
import QrScannerModal from "@/components/QrScannerModal";

const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:5000";
const HISTORY_KEY = "phishguard_scan_history_v1";
const THEME_KEY = "phishguard_theme_v1";
const MAX_HISTORY = 25;

const SAMPLE_URLS = [
  { label: "Google", url: "https://www.google.com" },
  { label: "GitHub", url: "https://github.com" },
  { label: "Wikipedia", url: "https://www.wikipedia.org" },
  { label: "Phishing Test", url: "http://paypal-secure-login.verify-account.xyz/update/password" },
  { label: "IP Address Attack", url: "http://93.184.216.34/admin/login" },
];

type Status = "idle" | "loading" | "success" | "error";
type Mode = "single" | "bulk" | "analytics";

function loadHistoryFromStorage(): ScanHistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export default function Home() {
  const [mode, setMode] = useState<Mode>("single");
  const [url, setUrl] = useState("");
  const [scannedUrl, setScannedUrl] = useState("");
  const [status, setStatus] = useState<Status>("idle");
  const [result, setResult] = useState<PredictionResult | null>(null);
  const [errMsg, setErrMsg] = useState("");
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [qrOpen, setQrOpen] = useState(false);

  const inputRef = useRef<HTMLInputElement>(null);
  const resultRef = useRef<HTMLDivElement>(null);

  const persistHistory = useCallback((items: ScanHistoryItem[]) => {
    setHistory(items);
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(items));
    } catch {
      // Ignore storage quota errors
    }
  }, []);

  const addHistoryEntries = useCallback(
    (entries: Array<{ url: string; result: PredictionResult }>) => {
      setHistory((prev) => {
        let next = [...prev];
        for (const entry of entries) {
          next = next.filter((item) => item.url !== entry.url);
          next.unshift({
            id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
            url: entry.url,
            scannedAt: Date.now(),
            result: entry.result,
          });
        }
        next = next.slice(0, MAX_HISTORY);
        try {
          localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
        } catch {
          // Ignore quota errors
        }
        return next;
      });
    },
    []
  );

  const checkUrl = useCallback(
    async (targetUrl?: string) => {
      const toCheck = (targetUrl ?? url).trim();
      if (!toCheck) {
        inputRef.current?.focus();
        return;
      }

      setStatus("loading");
      setResult(null);
      setErrMsg("");
      setScannedUrl(toCheck);

      try {
        const res = await fetch(`${API_URL}/predict`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: toCheck }),
        });

        const data = await res.json();

        if (!res.ok) {
          const msg = data.reason ? `${data.error} (${data.reason})` : (data.error ?? "Failed to analyze URL.");
          setErrMsg(msg);
          setStatus("error");
          return;
        }

        const typed = data as PredictionResult;
        setResult(typed);
        setStatus("success");
        addHistoryEntries([{ url: toCheck, result: typed }]);

        setTimeout(() => {
          resultRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }, 100);
      } catch {
        setErrMsg("Cannot connect to analysis backend. Please ensure the backend server is reachable.");
        setStatus("error");
      }
    },
    [url, addHistoryEntries]
  );

  // Hydrate history, theme, & support deep link from Chrome Extension / Share link: /?url=https://...
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const paramUrl = params.get("url")?.trim();
    const savedTheme = (() => {
      try {
        return localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark";
      } catch {
        return "dark";
      }
    })();

    let cancelled = false;
    Promise.resolve().then(() => {
      if (cancelled) return;
      setTheme(savedTheme);
      document.documentElement.classList.toggle("light", savedTheme === "light");
      setHistory(loadHistoryFromStorage());
      if (paramUrl) {
        setUrl(paramUrl);
        checkUrl(paramUrl);
      }
    });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    document.documentElement.classList.toggle("light", next === "light");
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      // Ignore storage errors
    }
  };

  const inspectCachedResult = (targetUrl: string, cachedResult: PredictionResult) => {
    setMode("single");
    setUrl(targetUrl);
    setScannedUrl(targetUrl);
    setResult(cachedResult);
    setErrMsg("");
    setStatus("success");
    setTimeout(() => {
      resultRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }, 80);
  };

  const handleKey = (e: React.KeyboardEvent) => {
    if (e.key === "Enter") checkUrl();
  };

  return (
    <div className="min-h-screen bg-grid-pattern text-slate-100 flex flex-col">
      {/* U8 — Accessibility Skip Link */}
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:top-3 focus:left-3 focus:z-50 focus:px-3 focus:py-2 focus:rounded-md focus:bg-blue-600 focus:text-white focus:text-xs font-semibold"
      >
        Skip to main content
      </a>

      {/* ── Top Header Bar ── */}
      <header className="border-b border-slate-800/80 bg-slate-900/60 backdrop-blur-md sticky top-0 z-30">
        <div className="max-w-4xl mx-auto px-4 h-16 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div
              className="w-8 h-8 rounded-lg bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400"
              aria-hidden="true"
            >
              <svg width="16" height="16" style={{ width: 16, height: 16 }} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
            </div>
            <span className="font-bold text-lg tracking-tight text-white">PhishGuard</span>
          </div>
          <div className="flex items-center gap-2.5">
            <PwaManager />
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
              className="text-xs font-medium px-2.5 py-1 rounded-md bg-slate-800/80 hover:bg-slate-800 text-slate-300 border border-slate-700/60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
            >
              {theme === "dark" ? "☀️ Light" : "🌙 Dark"}
            </button>
            <span className="hidden sm:inline-block text-xs font-medium text-slate-400 bg-slate-800/80 px-2.5 py-1 rounded-md border border-slate-700/60">
              URL Threat Detection
            </span>
          </div>
        </div>
      </header>

      {/* ── Main Content Container ── */}
      <main id="main-content" className="flex-1 max-w-4xl w-full mx-auto px-4 py-10 space-y-8">
        {/* Hero Title */}
        <div className="text-center space-y-2 max-w-xl mx-auto">
          <h1 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight">
            Check URL Safety
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            Scan single links or bulk URL batches for phishing threats with real-time explainable AI.
          </p>
        </div>

        {/* Mode Switcher Tabs (U2 + U8 Accessible Tablist) */}
        <div className="flex justify-center">
          <div
            role="tablist"
            aria-label="Scan mode"
            className="inline-flex p-1 rounded-xl bg-slate-900/90 border border-slate-800"
          >
            <button
              role="tab"
              type="button"
              id="tab-single"
              aria-selected={mode === "single"}
              aria-controls="panel-single"
              onClick={() => setMode("single")}
              className={`px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                mode === "single"
                  ? "bg-blue-600 text-white shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Single URL Scan
            </button>
            <button
              role="tab"
              type="button"
              id="tab-bulk"
              aria-selected={mode === "bulk"}
              aria-controls="panel-bulk"
              onClick={() => setMode("bulk")}
              className={`px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                mode === "bulk"
                  ? "bg-blue-600 text-white shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Bulk Checker (Up to 20)
            </button>
            <button
              role="tab"
              type="button"
              id="tab-analytics"
              aria-selected={mode === "analytics"}
              aria-controls="panel-analytics"
              onClick={() => setMode("analytics")}
              className={`px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                mode === "analytics"
                  ? "bg-blue-600 text-white shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Analytics &amp; Feed
            </button>
          </div>
        </div>

        {mode === "single" ? (
          <div id="panel-single" role="tabpanel" aria-labelledby="tab-single" className="space-y-6">
            {/* ── Input Box Card ── */}
            <div className="card-clean rounded-xl p-5 sm:p-6 space-y-4">
              <label htmlFor="url-input" className="block text-xs font-semibold uppercase tracking-wider text-slate-300">
                Enter Website Address (URL)
              </label>

              <div className="flex flex-col sm:flex-row gap-3">
                <div className="relative flex-1 flex items-center bg-slate-950 border border-slate-800 rounded-lg px-3.5 focus-within:border-blue-500 focus-within:ring-1 focus-within:ring-blue-500 transition-colors">
                  <svg width="16" height="16" style={{ width: 16, height: 16 }} className="text-slate-500 shrink-0 mr-2.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
                    <path strokeLinecap="round" strokeLinejoin="round" d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" />
                  </svg>
                  <input
                    ref={inputRef}
                    id="url-input"
                    type="text"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    onKeyDown={handleKey}
                    placeholder="https://example.com/login"
                    className="w-full bg-transparent py-3 text-sm text-slate-100 placeholder-slate-500 focus:outline-none font-mono"
                    autoComplete="off"
                    spellCheck={false}
                  />
                  {url && (
                    <button
                      type="button"
                      onClick={() => setUrl("")}
                      aria-label="Clear URL input"
                      className="text-slate-500 hover:text-slate-300 text-xs px-1.5 py-1 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                      title="Clear input"
                    >
                      ✕
                    </button>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => setQrOpen(true)}
                  aria-label="Scan QR code to extract URL"
                  title="Scan QR Code"
                  className="px-4 py-3 rounded-lg font-semibold text-xs sm:text-sm text-slate-200 bg-slate-800/90 hover:bg-slate-800 border border-slate-700/80 transition-all shrink-0 flex items-center justify-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                >
                  <span aria-hidden="true">📷</span>
                  <span>QR</span>
                </button>

                <button
                  id="check-url-btn"
                  type="button"
                  onClick={() => checkUrl()}
                  disabled={status === "loading"}
                  className="px-6 py-3 rounded-lg font-semibold text-sm text-white bg-blue-600 hover:bg-blue-500 active:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-all shrink-0 flex items-center justify-center gap-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                >
                  {status === "loading" ? (
                    <>
                      <svg width="16" height="16" style={{ width: 16, height: 16 }} className="animate-spin" fill="none" viewBox="0 0 24 24" aria-hidden="true">
                        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                        <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8z" />
                      </svg>
                      <span>Scanning...</span>
                    </>
                  ) : (
                    "Scan URL"
                  )}
                </button>
              </div>

              {/* Quick sample chips */}
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <span className="text-xs text-slate-500">Quick Test:</span>
                {SAMPLE_URLS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => {
                      setUrl(sample.url);
                      checkUrl(sample.url);
                    }}
                    className="text-xs px-2.5 py-1 rounded-md bg-slate-800/80 hover:bg-slate-800 text-slate-300 hover:text-white border border-slate-700/60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>

            {/* ── Error Banner ── */}
            {status === "error" && (
              <div role="alert" className="card-danger rounded-xl p-4 flex items-start gap-3 animate-fade-in">
                <svg width="20" height="20" style={{ width: 20, height: 20 }} className="text-red-400 shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                <div>
                  <h3 className="text-sm font-semibold text-red-400">Analysis Error</h3>
                  <p className="text-xs text-slate-300 mt-0.5">{errMsg}</p>
                </div>
              </div>
            )}

            {/* ── Results Container ── */}
            {status === "success" && result && (
              <div ref={resultRef} aria-live="polite" className="space-y-6 animate-fade-in">
                <ResultCard result={result} scannedUrl={scannedUrl} apiUrl={API_URL} />
                <AnalysisSummary result={result} />
                <ShapChart reasons={result.reasons} />

                {/* ── Collapsible Raw Features ── */}
                <details className="card-clean rounded-xl overflow-hidden group">
                  <summary className="px-5 py-3.5 cursor-pointer flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-slate-400 hover:text-slate-200 transition-colors list-none select-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500">
                    <span>Extracted Feature Breakdown (36 Features)</span>
                    <svg
                      width="16"
                      height="16"
                      style={{ width: 16, height: 16 }}
                      className="text-slate-500 group-open:rotate-180 transition-transform"
                      fill="none"
                      viewBox="0 0 24 24"
                      stroke="currentColor"
                      strokeWidth={2}
                      aria-hidden="true"
                    >
                      <path strokeLinecap="round" strokeLinejoin="round" d="M19 9l-7 7-7-7" />
                    </svg>
                  </summary>
                  <div className="px-5 pb-5 pt-2 border-t border-slate-800">
                    <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2">
                      {Object.entries(result.feature_values).map(([key, val]) => (
                        <div
                          key={key}
                          className="p-2.5 rounded bg-slate-950/80 border border-slate-800/80 flex flex-col justify-between"
                        >
                          <span className="text-[11px] text-slate-400 truncate" title={key}>
                            {key.replace(/_/g, " ")}
                          </span>
                          <span className="text-xs font-mono font-semibold text-slate-200 mt-1">
                            {typeof val === "number" ? (Number.isInteger(val) ? val : val.toFixed(3)) : val}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </details>
              </div>
            )}
          </div>
        ) : mode === "bulk" ? (
          <div id="panel-bulk" role="tabpanel" aria-labelledby="tab-bulk">
            <BulkChecker
              apiUrl={API_URL}
              onInspectResult={inspectCachedResult}
              onBatchComplete={addHistoryEntries}
            />
          </div>
        ) : (
          <div id="panel-analytics" role="tabpanel" aria-labelledby="tab-analytics">
            <AnalyticsDashboard apiUrl={API_URL} />
          </div>
        )}

        {/* U1 — Local Scan History */}
        <ScanHistory
          items={history}
          onSelect={inspectCachedResult}
          onDelete={(id) => persistHistory(history.filter((item) => item.id !== id))}
          onClear={() => persistHistory([])}
        />
      </main>

      {/* U6 — QR Code URL Scanner Modal */}
      <QrScannerModal
        open={qrOpen}
        onClose={() => setQrOpen(false)}
        onDetectedUrl={(detected) => {
          setMode("single");
          setUrl(detected);
          checkUrl(detected);
        }}
      />

      {/* ── Simple Footer ── */}
      <footer className="border-t border-slate-800/80 py-6 mt-auto text-center text-xs text-slate-400">
        <p>PhishGuard • Intelligent URL Threat & Phishing Detection</p>
      </footer>
    </div>
  );
}
