"use client";

import { useState, useEffect, useCallback, useRef } from "react";
import { AnalyticsSummary } from "@/types/prediction";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";

interface Props {
  apiUrl: string;
}

/**
 * A1–A3 — Admin Analytics Dashboard, Phishing Trend Charts, & Threat Feed Export.
 */
export default function AnalyticsDashboard({ apiUrl }: Props) {
  const [granularity, setGranularity] = useState<"hour" | "day">("hour");
  const [adminKey, setAdminKey] = useState("");
  const adminKeyRef = useRef("");
  const [data, setData] = useState<AnalyticsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchSummary = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const headers: Record<string, string> = {};
      const key = adminKeyRef.current.trim();
      if (key) headers["X-API-Key"] = key;

      const res = await fetch(`${apiUrl}/analytics/summary?granularity=${granularity}`, {
        headers,
      });
      const json = await res.json();
      if (!res.ok) {
        setError(json.error ?? "Failed to load analytics.");
        setData(null);
        return;
      }
      setData(json as AnalyticsSummary);
    } catch {
      setError("Cannot reach analytics endpoint. Ensure backend is running.");
    } finally {
      setLoading(false);
    }
  }, [apiUrl, granularity]);

  useEffect(() => {
    let cancelled = false;
    Promise.resolve().then(() => {
      if (!cancelled) {
        void fetchSummary();
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchSummary]);

  const downloadFeed = async (fmt: "csv" | "json") => {
    try {
      const headers: Record<string, string> = {};
      if (adminKey.trim()) headers["X-API-Key"] = adminKey.trim();
      const res = await fetch(`${apiUrl}/analytics/threat-feed?format=${fmt}&limit=200`, { headers });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setError(err.error ?? `Threat feed export failed (${res.status}).`);
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `phishguard-threat-feed.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setError("Failed to export threat feed.");
    }
  };

  return (
    <div className="space-y-6">
      {/* Controls bar */}
      <div className="card-clean rounded-xl p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 mr-1">
            Trend Window:
          </span>
          {(["hour", "day"] as const).map((g) => (
            <button
              key={g}
              type="button"
              onClick={() => setGranularity(g)}
              aria-pressed={granularity === g}
              className={`text-xs px-3 py-1.5 rounded-lg border transition-colors ${
                granularity === g
                  ? "bg-blue-600/20 text-blue-300 border-blue-500/40 font-semibold"
                  : "bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200"
              }`}
            >
              {g === "hour" ? "Hourly" : "Daily"}
            </button>
          ))}
          <button
            type="button"
            onClick={fetchSummary}
            className="text-xs px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
          >
            Refresh
          </button>
        </div>

        {/* Optional Admin Key + A2 Threat Feed Export */}
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="password"
            value={adminKey}
            onChange={(e) => {
              setAdminKey(e.target.value);
              adminKeyRef.current = e.target.value;
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") void fetchSummary();
            }}
            placeholder="Admin Key (if enabled)"
            aria-label="Admin API Key"
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-blue-500 font-mono w-40"
          />
          <button
            type="button"
            onClick={() => downloadFeed("csv")}
            className="text-xs px-3 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-500/30 transition-colors"
          >
            Export Feed CSV
          </button>
          <button
            type="button"
            onClick={() => downloadFeed("json")}
            className="text-xs px-3 py-1.5 rounded-lg bg-blue-600/20 hover:bg-blue-600/30 text-blue-300 border border-blue-500/30 transition-colors"
          >
            Export Feed JSON
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="card-danger rounded-xl p-4 text-xs text-red-300">
          <strong className="font-semibold text-red-400">Analytics Error: </strong>
          {error}
        </div>
      )}

      {loading && !data ? (
        <div className="card-clean rounded-xl p-10 text-center text-xs text-slate-400">
          Loading telemetry & threat analytics...
        </div>
      ) : data ? (
        <>
          {/* A1 — KPI Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            {[
              { label: "Total Scans", value: String(data.total_scans), accent: "text-white" },
              {
                label: "Phishing Found",
                value: `${data.phishing_detected} (${data.detection_rate_pct}%)`,
                accent: "text-red-400",
              },
              { label: "Safe URLs", value: String(data.legitimate_detected), accent: "text-emerald-400" },
              { label: "Cache Hit Rate", value: `${data.cache_hit_rate_pct}%`, accent: "text-blue-400" },
              { label: "Avg Latency", value: `${data.avg_latency_ms} ms`, accent: "text-slate-200" },
              {
                label: "SSRF Blocked / FB",
                value: `${data.ssrf_blocked_total} / ${data.feedback_total}`,
                accent: "text-amber-300",
              },
            ].map((kpi) => (
              <div key={kpi.label} className="card-clean rounded-xl p-3.5">
                <p className="text-[11px] uppercase tracking-wider text-slate-400">{kpi.label}</p>
                <p className={`text-base font-bold font-mono mt-1 ${kpi.accent}`}>{kpi.value}</p>
              </div>
            ))}
          </div>

          {/* A3 — Phishing Trend Chart */}
          <div className="card-clean rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-white">Detection Trend Over Time</h2>
                <p className="text-xs text-slate-400">
                  Phishing vs. Legitimate scan volume ({granularity === "hour" ? "last 24 hours" : "last 24 days"})
                </p>
              </div>
              <div className="flex items-center gap-4 text-xs">
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="w-2.5 h-2.5 rounded-sm bg-red-500 inline-block" />
                  Phishing
                </span>
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500 inline-block" />
                  Legitimate
                </span>
              </div>
            </div>

            {data.trends.length === 0 ? (
              <p className="text-xs text-slate-500 py-10 text-center">
                No scan events recorded yet. Scan a few URLs to populate trends.
              </p>
            ) : (
              <div className="w-full h-[260px]">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.trends} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis
                      dataKey="bucket"
                      tick={{ fill: "#94a3b8", fontSize: 11 }}
                      axisLine={{ stroke: "#334155" }}
                      tickLine={false}
                      tickFormatter={(v) => (granularity === "hour" ? String(v).slice(11) : String(v))}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "#94a3b8", fontSize: 11 }}
                      axisLine={{ stroke: "#334155" }}
                      tickLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        borderRadius: "8px",
                        fontSize: "12px",
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="legitimate"
                      name="Legitimate"
                      stackId="1"
                      stroke="#10b981"
                      fill="rgba(16, 185, 129, 0.25)"
                    />
                    <Area
                      type="monotone"
                      dataKey="phishing"
                      name="Phishing"
                      stackId="1"
                      stroke="#ef4444"
                      fill="rgba(239, 68, 68, 0.35)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          {/* A1/A2 — Top Phishing Domains + Recent Flagged Feed */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="card-clean rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-bold text-white">Top Flagged Phishing Domains</h3>
              {data.top_phishing_domains.length === 0 ? (
                <p className="text-xs text-slate-500 py-4">No phishing domains recorded yet.</p>
              ) : (
                <ul className="space-y-2">
                  {data.top_phishing_domains.map((d) => (
                    <li
                      key={d.domain}
                      className="flex items-center justify-between px-3 py-2 rounded-lg bg-slate-950/70 border border-slate-800/80 text-xs"
                    >
                      <span className="font-mono text-slate-200 truncate">{d.domain}</span>
                      <span className="font-mono font-semibold text-red-400 bg-red-500/10 px-2 py-0.5 rounded">
                        {d.count} hits
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="card-clean rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-bold text-white">Recent Threat Feed Preview</h3>
              {data.recent_flagged.length === 0 ? (
                <p className="text-xs text-slate-500 py-4">No phishing URLs detected yet.</p>
              ) : (
                <ul className="space-y-2 max-h-64 overflow-y-auto pr-1">
                  {data.recent_flagged.slice(0, 10).map((t, i) => (
                    <li
                      key={`${t.url}-${i}`}
                      className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80 text-xs space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-red-300 truncate" title={t.url}>
                          {t.url}
                        </span>
                        <span className="font-mono text-red-400 font-semibold shrink-0">
                          {t.confidence.toFixed(1)}%
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-500">
                        {t.ts} • {t.protocol_security ?? "—"}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
}
