"use client";

import { useEffect, useState } from "react";

interface Props {
  phishingProbability: number; // 0..1
  isPhishing: boolean;
}

/**
 * U5 — Animated radial threat meter showing phishing probability (0-100%).
 */
export default function ThreatGauge({ phishingProbability, isPhishing }: Props) {
  const targetPct = Math.max(0, Math.min(100, phishingProbability * 100));
  const [animatedPct, setAnimatedPct] = useState(0);

  useEffect(() => {
    const timer = setTimeout(() => setAnimatedPct(targetPct), 80);
    return () => clearTimeout(timer);
  }, [targetPct]);

  const size = 120;
  const stroke = 10;
  const radius = (size - stroke) / 2;
  const circumference = Math.PI * radius; // semi-circle arc length
  const dashOffset = circumference - (animatedPct / 100) * circumference;

  const strokeColor =
    isPhishing || targetPct >= 42
      ? "#ef4444"
      : targetPct >= 25
      ? "#f59e0b"
      : "#10b981";

  const riskLabel =
    targetPct >= 75
      ? "Critical Risk"
      : targetPct >= 42
      ? "High Risk"
      : targetPct >= 20
      ? "Low-Mod Risk"
      : "Minimal Risk";

  return (
    <div
      className="flex flex-col items-center justify-center shrink-0 px-3 py-2 rounded-xl bg-slate-900/70 border border-slate-800/90"
      aria-label={`Phishing risk score ${targetPct.toFixed(1)} percent, ${riskLabel}`}
    >
      <div className="relative flex items-end justify-center" style={{ width: size, height: 70 }}>
        <svg
          width={size}
          height={70}
          viewBox={`0 0 ${size} 70`}
          aria-hidden="true"
        >
          {/* Background track arc */}
          <path
            d={`M ${stroke / 2} 62 A ${radius} ${radius} 0 0 1 ${size - stroke / 2} 62`}
            fill="none"
            stroke="#1e293b"
            strokeWidth={stroke}
            strokeLinecap="round"
          />
          {/* Animated value arc */}
          <path
            d={`M ${stroke / 2} 62 A ${radius} ${radius} 0 0 1 ${size - stroke / 2} 62`}
            fill="none"
            stroke={strokeColor}
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            style={{
              transition: "stroke-dashoffset 0.8s cubic-bezier(0.16, 1, 0.3, 1), stroke 0.3s ease",
            }}
          />
        </svg>
        <div className="absolute bottom-1 text-center leading-tight">
          <span className="text-lg font-extrabold font-mono text-white">
            {targetPct.toFixed(1)}%
          </span>
        </div>
      </div>
      <span
        className="text-[10px] font-semibold uppercase tracking-wider mt-1"
        style={{ color: strokeColor }}
      >
        {riskLabel}
      </span>
    </div>
  );
}
