"use client";

import { useState } from "react";
import { BatchPredictionResponse, PredictionResult } from "@/types/prediction";

interface Props {
  apiUrl: string;
  onInspectResult: (url: string, result: PredictionResult) => void;
  onBatchComplete?: (items: Array<{ url: string; result: PredictionResult }>) => void;
}

const SAMPLE_BATCH = [
  "https://www.google.com",
  "https://github.com",
  "http://paypal-secure-login.verify-account.xyz/update/password",
  "http://93.184.216.34/admin/login",
  "https://www.wikipedia.org",
].join("\n");

/**
 * U2 — Bulk URL checker backed by POST /predict/batch (up to 20 URLs).
 */
export default function BulkChecker({ apiUrl, onInspectResult, onBatchComplete }: Props) {
  const [rawInput, setRawInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [batchResult, setBatchResult] = useState<BatchPredictionResponse | null>(null);

  const parsedUrls = Array.from(
    new Set(
      rawInput
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
    )
  );

  const runBatchScan = async () => {
    if (parsedUrls.length === 0) {
      setError("Paste at least 1 URL (one per line).");
      return;
    }
    if (parsedUrls.length > 20) {
      setError(`Maximum 20 URLs per batch (you entered ${parsedUrls.length}).`);
      return;
    }

    setLoading(true);
    setError("");
    setBatchResult(null);

    try {
      const res = await fetch(`${apiUrl}/predict/batch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls: parsedUrls }),
      });

      const data = await res.json();
      if (!res.ok) {
        setError(data.reason ? `${data.error} (${data.reason})` : (data.error ?? "Batch scan failed."));
        return;
      }

      const typed = data as BatchPredictionResponse;
      setBatchResult(typed);

      if (onBatchComplete) {
        const validItems = typed.results
          .filter((item): item is typeof item & { result: PredictionResult } => item.ok && Boolean(item.result))
          .map((item) => ({ url: item.url, result: item.result }));
        if (validItems.length > 0) onBatchComplete(validItems);
      }
    } catch {
      setError("Cannot connect to analysis backend. Please ensure the backend server is reachable.");
    } finally {
      setLoading(false);
    }
  };

  const exportBatchCsv = () => {
    if (!batchResult) return;
    const header = "url,status,prediction,confidence,phishing_probability,error\n";
    const rows = batchResult.results.map((item) => {
      const safeUrl = `"${item.url.replace(/"/g, '""')}"`;
      if (item.ok && item.result) {
        return `${safeUrl},ok,${item.result.prediction},${item.result.confidence},${item.result.phishing_probability},`;
      }
      const errText = `"${(item.reason || item.error || "Error").replace(/"/g, '""')}"`;
      return `${safeUrl},error,,,,${errText}`;
    });
    const blob = new Blob([header + rows.join("\n")], { type: "text/csv;charset=utf-8;" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `phishguard-batch-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  };

  return (
    <div className="space-y-5">
      <div className="card-clean rounded-xl p-5 sm:p-6 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <label
            htmlFor="bulk-url-input"
            className="block text-xs font-semibold uppercase tracking-wider text-slate-300"
          >
            Paste URLs to Scan (1–20, one per line)
          </label>
          <span
            className={`text-xs font-mono ${
              parsedUrls.length > 20 ? "text-red-400 font-semibold" : "text-slate-400"
            }`}
          >
            {parsedUrls.length} / 20 unique URLs
          </span>
        </div>

        <textarea
          id="bulk-url-input"
          rows={6}
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          placeholder={"https://www.google.com\nhttp://paypal-secure-login.verify-account.xyz/update/password\nhttps://github.com"}
          spellCheck={false}
          className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3.5 text-xs sm:text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 font-mono resize-y"
        />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setRawInput(SAMPLE_BATCH);
                setError("");
              }}
              className="text-xs px-2.5 py-1.5 rounded-md bg-slate-800/80 hover:bg-slate-800 text-slate-300 hover:text-white border border-slate-700/60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
            >
              Load Sample Pack
            </button>
            {rawInput && (
              <button
                type="button"
                onClick={() => {
                  setRawInput("");
                  setBatchResult(null);
                  setError("");
                }}
                className="text-xs px-2.5 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-800 transition-colors"
              >
                Clear
              </button>
            )}
          </div>

          <button
            type="button"
            onClick={runBatchScan}
            disabled={loading || parsedUrls.length === 0 || parsedUrls.length > 20}
            className="px-5 py-2.5 rounded-lg font-semibold text-sm text-white bg-blue-600 hover:bg-blue-500 active:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center gap-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            {loading ? "Scanning Batch..." : `Scan ${parsedUrls.length || ""} URLs`}
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="card-danger rounded-xl p-4 text-xs text-red-300">
          <strong className="font-semibold text-red-400">Batch Error: </strong>
          {error}
        </div>
      )}

      {batchResult && (
        <div className="card-clean rounded-xl p-5 space-y-4 animate-fade-in" aria-live="polite">
          {/* Summary KPI strip */}
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-800">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="px-2.5 py-1 rounded-md bg-slate-800 text-slate-200 font-semibold">
                Scanned: {batchResult.count}
              </span>
              <span className="px-2.5 py-1 rounded-md bg-red-500/15 text-red-400 border border-red-500/30 font-semibold">
                Phishing: {batchResult.phishing_count}
              </span>
              <span className="px-2.5 py-1 rounded-md bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 font-semibold">
                Safe: {batchResult.count - batchResult.phishing_count - batchResult.error_count}
              </span>
              {batchResult.error_count > 0 && (
                <span className="px-2.5 py-1 rounded-md bg-amber-500/15 text-amber-300 border border-amber-500/30 font-semibold">
                  Blocked/Errors: {batchResult.error_count}
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={exportBatchCsv}
              className="text-xs px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
            >
              Export Results CSV
            </button>
          </div>

          {/* Verdict table */}
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider text-[11px]">
                  <th className="py-2 pr-3">URL</th>
                  <th className="py-2 px-3">Verdict</th>
                  <th className="py-2 px-3">Confidence</th>
                  <th className="py-2 px-3 hidden sm:table-cell">Protocol</th>
                  <th className="py-2 pl-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {batchResult.results.map((item, idx) => {
                  const res = item.result;
                  const isPhishing = res?.prediction_class === 1;
                  return (
                    <tr key={`${item.url}-${idx}`} className="hover:bg-slate-900/50">
                      <td className="py-2.5 pr-3 max-w-[260px] truncate font-mono text-slate-200" title={item.url}>
                        {item.url}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        {item.ok && res ? (
                          <span
                            className={`text-[11px] font-semibold px-2 py-0.5 rounded border ${
                              isPhishing
                                ? "bg-red-500/15 text-red-400 border-red-500/30"
                                : "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
                            }`}
                          >
                            {res.prediction}
                          </span>
                        ) : (
                          <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                            Blocked / Error
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                        {item.ok && res ? `${res.confidence.toFixed(1)}%` : "—"}
                      </td>
                      <td className="py-2.5 px-3 text-slate-400 hidden sm:table-cell whitespace-nowrap">
                        {item.ok && res ? res.protocol_security : (item.reason || item.error)}
                      </td>
                      <td className="py-2.5 pl-3 text-right whitespace-nowrap">
                        {item.ok && res ? (
                          <button
                            type="button"
                            onClick={() => onInspectResult(item.url, res)}
                            className="text-blue-400 hover:text-blue-300 font-medium underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
                          >
                            Inspect
                          </button>
                        ) : (
                          <span className="text-slate-500 text-[11px]" title={item.reason || item.error}>
                            {item.reason ? "Security rule" : "Invalid"}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
