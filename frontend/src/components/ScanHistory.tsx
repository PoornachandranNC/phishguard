"use client";

import { useState, useMemo } from "react";
import { PredictionResult, ScanHistoryItem } from "@/types/prediction";

interface Props {
  items: ScanHistoryItem[];
  onSelect: (url: string, result: PredictionResult) => void;
  onDelete: (id: string) => void;
  onClear: () => void;
}

function formatRelativeTime(ts: number): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return new Date(ts).toLocaleDateString();
}

/**
 * U1 — LocalStorage-backed scan log with filter, restore, and CSV export.
 */
export default function ScanHistory({ items, onSelect, onDelete, onClear }: Props) {
  const [filter, setFilter] = useState<"all" | "Phishing" | "Legitimate">("all");
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    return items.filter((item) => {
      if (filter !== "all" && item.result.prediction !== filter) return false;
      if (query.trim() && !item.url.toLowerCase().includes(query.trim().toLowerCase())) {
        return false;
      }
      return true;
    });
  }, [items, filter, query]);

  const exportCsv = () => {
    const header = "timestamp,url,prediction,confidence,phishing_probability\n";
    const rows = items.map((item) => {
      const safeUrl = `"${item.url.replace(/"/g, '""')}"`;
      return `${new Date(item.scannedAt).toISOString()},${safeUrl},${item.result.prediction},${item.result.confidence},${item.result.phishing_probability}`;
    });
    const blob = new Blob([header + rows.join("\n")], { type: "text/csv;charset=utf-8;" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `phishguard-history-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  };

  if (items.length === 0) return null;

  return (
    <section
      aria-label="Recent Scan History"
      className="card-clean rounded-xl p-5 space-y-4"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <span>Recent Scan History</span>
            <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-700">
              {items.length}
            </span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Stored locally in your browser. Click any entry to reopen its analysis.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={exportCsv}
            className="text-xs px-2.5 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-800 text-slate-300 hover:text-white border border-slate-700/70 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            Export CSV
          </button>
          <button
            type="button"
            onClick={onClear}
            className="text-xs px-2.5 py-1.5 rounded-lg bg-red-500/10 hover:bg-red-500/20 text-red-400 border border-red-500/25 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500"
          >
            Clear All
          </button>
        </div>
      </div>

      {/* Filter bar */}
      <div className="flex flex-col sm:flex-row gap-2.5">
        <div className="flex items-center gap-1.5" role="group" aria-label="Filter history by verdict">
          {(["all", "Phishing", "Legitimate"] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setFilter(tab)}
              aria-pressed={filter === tab}
              className={`text-xs px-2.5 py-1 rounded-md border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                filter === tab
                  ? "bg-blue-600/20 text-blue-300 border-blue-500/40 font-semibold"
                  : "bg-slate-900/70 text-slate-400 border-slate-800 hover:text-slate-200"
              }`}
            >
              {tab === "all" ? "All" : tab}
            </button>
          ))}
        </div>

        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter history by domain or URL..."
          aria-label="Filter scan history"
          className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-blue-500 font-mono"
        />
      </div>

      {/* History list */}
      {filtered.length === 0 ? (
        <p className="text-xs text-slate-500 py-4 text-center">
          No matching entries found.
        </p>
      ) : (
        <ul className="space-y-2 max-h-72 overflow-y-auto pr-1">
          {filtered.map((item) => {
            const isPhishing = item.result.prediction_class === 1;
            return (
              <li
                key={item.id}
                className="flex items-center justify-between gap-3 p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80 hover:border-slate-700 transition-colors"
              >
                <button
                  type="button"
                  onClick={() => onSelect(item.url, item.result)}
                  className="flex-1 min-w-0 text-left flex items-center gap-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
                >
                  <span
                    className={`shrink-0 text-[11px] font-semibold px-2 py-0.5 rounded border ${
                      isPhishing
                        ? "bg-red-500/15 text-red-400 border-red-500/30"
                        : "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
                    }`}
                  >
                    {isPhishing ? "Phishing" : "Safe"}
                  </span>
                  <span className="text-xs font-mono text-slate-200 truncate">
                    {item.url}
                  </span>
                </button>

                <div className="flex items-center gap-2.5 shrink-0">
                  <span className="text-[11px] font-mono text-slate-400">
                    {item.result.confidence.toFixed(1)}%
                  </span>
                  <span className="text-[11px] text-slate-500 hidden sm:inline">
                    {formatRelativeTime(item.scannedAt)}
                  </span>
                  <button
                    type="button"
                    onClick={() => onDelete(item.id)}
                    aria-label={`Remove ${item.url} from history`}
                    className="text-slate-500 hover:text-red-400 text-xs px-1.5 py-0.5 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500"
                    title="Remove entry"
                  >
                    ✕
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
