"use client";

import { ShapReason } from "@/types/prediction";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
  ResponsiveContainer,
  ReferenceLine,
} from "recharts";

interface Props {
  reasons: ShapReason[];
}

const PHISHING_COLOR = "#f43f5e"; // Rose-500
const LEGIT_COLOR = "#10b981";    // Emerald-500

function formatFeatureName(name: string): string {
  return name.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const CustomTooltip = ({ active, payload }: any) => {
  if (active && payload && payload.length) {
    const d = payload[0].payload as ShapReason;
    const isPhishing = d.shap_value > 0;
    return (
      <div className="bg-slate-900 border border-slate-700 rounded-lg p-3 shadow-xl text-xs min-w-[190px]">
        <p className="font-semibold text-white mb-1.5">{formatFeatureName(d.feature)}</p>
        <div className="flex items-center justify-between gap-4 text-slate-300">
          <span>Impact Score:</span>
          <span className={`font-mono font-bold ${isPhishing ? "text-red-400" : "text-emerald-400"}`}>
            {d.shap_value > 0 ? "+" : ""}{d.shap_value.toFixed(4)}
          </span>
        </div>
        <p className={`mt-1.5 font-medium ${isPhishing ? "text-red-400/90" : "text-emerald-400/90"}`}>
          {isPhishing ? "→ Pushes toward Phishing" : "→ Pushes toward Legitimate"}
        </p>
      </div>
    );
  }
  return null;
};

export default function ShapChart({ reasons }: Props) {
  if (!reasons || reasons.length === 0) {
    return null;
  }

  // Sort by magnitude for display (limit to top 8 for clean view)
  const displayReasons = [...reasons]
    .sort((a, b) => Math.abs(b.shap_value) - Math.abs(a.shap_value))
    .slice(0, 8);

  return (
    <div className="card-clean rounded-xl p-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-5">
        <div>
          <h3 className="text-base font-bold text-white tracking-tight">
            Feature Impact Breakdown
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Key factors influencing the model&apos;s classification
          </p>
        </div>

        {/* Legend */}
        <div className="flex items-center gap-4 text-xs shrink-0">
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-sm bg-red-500 inline-block" />
            <span className="text-slate-300">Risk Factor</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500 inline-block" />
            <span className="text-slate-300">Safe Indicator</span>
          </div>
        </div>
      </div>

      <div className="w-full h-[320px]">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={displayReasons}
            layout="vertical"
            margin={{ top: 5, right: 20, left: 10, bottom: 5 }}
            barCategoryGap="25%"
          >
            <CartesianGrid strokeDasharray="2 2" stroke="#1e293b" horizontal={false} />
            <XAxis
              type="number"
              tick={{ fill: "#94a3b8", fontSize: 11 }}
              axisLine={{ stroke: "#334155" }}
              tickLine={false}
              tickFormatter={(v) => v.toFixed(2)}
            />
            <YAxis
              dataKey="feature"
              type="category"
              tick={{ fill: "#e2e8f0", fontSize: 11, fontWeight: 500 }}
              axisLine={{ stroke: "#334155" }}
              tickLine={false}
              width={160}
              tickFormatter={formatFeatureName}
            />
            <Tooltip content={<CustomTooltip />} cursor={{ fill: "rgba(255,255,255,0.03)" }} />
            <ReferenceLine x={0} stroke="#475569" strokeWidth={1} />
            <Bar dataKey="shap_value" radius={[3, 3, 3, 3]}>
              {displayReasons.map((entry, index) => (
                <Cell
                  key={`cell-${index}`}
                  fill={entry.shap_value > 0 ? PHISHING_COLOR : LEGIT_COLOR}
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
