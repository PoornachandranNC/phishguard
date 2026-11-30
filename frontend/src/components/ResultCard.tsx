"use client";

import { PredictionResult } from "@/types/prediction";
import { useEffect, useState } from "react";
import ThreatGauge from "@/components/ThreatGauge";

interface Props {
  result: PredictionResult;
  scannedUrl: string;
  apiUrl: string;
}

function ProbabilityBar({
  label,
  percentage,
  isDanger,
}: {
  label: string;
  percentage: number;
  isDanger: boolean;
}) {
  const [width, setWidth] = useState(0);

  useEffect(() => {
    const timer = setTimeout(() => setWidth(percentage), 80);
    return () => clearTimeout(timer);
  }, [percentage]);

  const barColor = isDanger ? "bg-red-500" : "bg-emerald-500";
  const textColor = isDanger ? "text-red-400" : "text-emerald-400";

  return (
    <div className="space-y-1.5">
      <div className="flex justify-between items-center text-xs">
        <span className="text-slate-300 font-medium">{label}</span>
        <span className={`font-mono font-semibold ${textColor}`}>
          {percentage.toFixed(1)}%
        </span>
      </div>
      <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full prob-fill ${barColor}`}
          style={{ width: `${width}%` }}
        />
      </div>
    </div>
  );
}

export default function ResultCard({ result, scannedUrl, apiUrl }: Props) {
  const isPhishing = result.prediction_class === 1;
  const phishPct = result.phishing_probability * 100;
  const legitPct = result.legitimate_probability * 100;
  const isProtocolInsecure = result.protocol_status === "insecure";

  const [copied, setCopied] = useState(false);
  const [feedbackState, setFeedbackState] = useState<"idle" | "sending" | "sent" | "error">("idle");
  const [feedbackMsg, setFeedbackMsg] = useState("");

  // Reset feedback/copy banner whenever a new URL result is displayed
  useEffect(() => {
    const timer = setTimeout(() => {
      setFeedbackState("idle");
      setFeedbackMsg("");
      setCopied(false);
    }, 0);
    return () => clearTimeout(timer);
  }, [scannedUrl, result.prediction]);

  const copyShareLink = async () => {
    const target = scannedUrl || result.url || "";
    if (!target) return;
    const shareUrl = `${window.location.origin}/?url=${encodeURIComponent(target)}`;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopied(true);
      setTimeout(() => setCopied(false), 2200);
    } catch {
      setCopied(false);
    }
  };

  const submitFeedback = async (reportedLabel: "Legitimate" | "Phishing") => {
    const target = scannedUrl || result.url || "";
    if (!target || feedbackState === "sending") return;
    setFeedbackState("sending");
    setFeedbackMsg("");
    try {
      const res = await fetch(`${apiUrl}/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: target,
          reported_label: reportedLabel,
          model_prediction: result.prediction,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedbackState("error");
        setFeedbackMsg(data.error ?? "Failed to submit feedback.");
        return;
      }
      setFeedbackState("sent");
      setFeedbackMsg(`Reported as ${reportedLabel}. Thank you for improving PhishGuard!`);
    } catch {
      setFeedbackState("error");
      setFeedbackMsg("Could not reach feedback endpoint.");
    }
  };

  return (
    <section
      aria-label="URL Scan Result"
      className={`rounded-xl p-6 transition-all duration-300 ${
        isPhishing ? "card-danger" : "card-safe"
      }`}
    >
      {/* ── Status Header + Radial Threat Meter (U5) ── */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-slate-800/80">
        <div className="flex items-start sm:items-center gap-3.5 min-w-0">
          <div
            className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 ${
              isPhishing
                ? "bg-red-500/10 text-red-400 border border-red-500/20"
                : "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
            }`}
            aria-hidden="true"
          >
            {isPhishing ? (
              <svg width="20" height="20" style={{ width: 20, height: 20 }} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
              </svg>
            ) : (
              <svg width="20" height="20" style={{ width: 20, height: 20 }} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
            )}
          </div>

          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-xl font-bold text-white tracking-tight">
                {isPhishing ? "Phishing Threat Detected" : "Legitimate URL"}
              </h2>
              <span
                className={`text-[11px] font-semibold px-2 py-0.5 rounded-md uppercase tracking-wider ${
                  isPhishing
                    ? "bg-red-500/15 text-red-400 border border-red-500/30"
                    : "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
                }`}
              >
                {isPhishing ? "High Risk" : "Safe"}
              </span>

              {/* Protocol Security Badge */}
              {result.protocol_security && (
                <span
                  className={`text-[11px] font-medium px-2 py-0.5 rounded-md border ${
                    result.protocol_status === "insecure"
                      ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
                      : result.protocol_status === "secure"
                      ? "bg-slate-800 text-slate-300 border-slate-700"
                      : "bg-red-500/10 text-red-300 border-red-500/20"
                  }`}
                >
                  {result.protocol_status === "secure" ? "🔒 " : result.protocol_status === "insecure" ? "⚠️ " : "🚨 "}
                  {result.protocol_security}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400 mt-1">
              <span>
                Confidence: <span className="text-slate-200 font-semibold">{result.confidence}%</span>
              </span>
              {typeof result.inference_ms === "number" && (
                <span className="font-mono text-[11px] text-slate-400">
                  • {result.inference_ms} ms
                </span>
              )}
              {result.cached && (
                <span className="text-[11px] px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-300 border border-blue-500/30">
                  Cached
                </span>
              )}
            </div>

            {scannedUrl && (
              <p className="text-xs font-mono text-slate-400 truncate max-w-md mt-1" title={scannedUrl}>
                {scannedUrl}
              </p>
            )}
          </div>
        </div>

        {/* U5 Radial Threat Gauge */}
        <ThreatGauge
          phishingProbability={result.phishing_probability}
          isPhishing={isPhishing}
        />
      </div>

      {/* ── Transport Advisory Notice ── */}
      {result.security_advisory && (
        <div
          className={`mt-4 p-3 rounded-lg text-xs flex items-start gap-2.5 ${
            isProtocolInsecure
              ? "bg-amber-950/40 border border-amber-500/30 text-amber-200/90"
              : isPhishing
              ? "bg-red-950/40 border border-red-500/20 text-red-200/90"
              : "bg-slate-900/60 border border-slate-800 text-slate-300"
          }`}
        >
          <span className="shrink-0 text-sm mt-[-1px]" aria-hidden="true">
            {isProtocolInsecure ? "⚠️" : isPhishing ? "🚨" : "🛡️"}
          </span>
          <p className="leading-relaxed">{result.security_advisory}</p>
        </div>
      )}

      {/* ── Probabilities Grid ── */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 py-5 border-b border-slate-800/80">
        <ProbabilityBar
          label="Legitimate Probability"
          percentage={legitPct}
          isDanger={false}
        />
        <ProbabilityBar
          label="Phishing Probability"
          percentage={phishPct}
          isDanger={true}
        />
      </div>

      {/* ── Key Signals ── */}
      {result.reasons && result.reasons.length > 0 && (
        <div className="pt-4 pb-4 border-b border-slate-800/80">
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
            Primary Decision Factors
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {result.reasons.slice(0, 4).map((r, i) => {
              const isP = r.shap_value > 0;
              const formattedName = r.feature
                .replace(/_/g, " ")
                .replace(/\b\w/g, (c) => c.toUpperCase());

              return (
                <div
                  key={i}
                  className="flex items-center justify-between gap-3 px-3 py-2 rounded-lg bg-slate-900/60 border border-slate-800"
                >
                  <span className="text-xs text-slate-300 font-medium truncate">
                    {formattedName}
                  </span>
                  <span
                    className={`text-xs font-mono font-semibold shrink-0 px-1.5 py-0.5 rounded ${
                      isP
                        ? "text-red-400 bg-red-500/10"
                        : "text-emerald-400 bg-emerald-500/10"
                    }`}
                  >
                    {isP ? "+ " : "- "}
                    {Math.abs(r.shap_value).toFixed(3)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ── B3 / S1 / S2 Threat Intelligence & DNS/TLS Enrichment ── */}
      {result.threat_intel && (
        <div className="pt-4 pb-4 border-b border-slate-800/80 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Live Threat Intelligence &amp; DNS/TLS
            </p>
            {result.threat_intel.external_threat_flagged && (
              <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-red-500/20 text-red-400 border border-red-500/30">
                External Threat Flagged
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
            {/* DNS / TLS (B3) */}
            <div className="px-3 py-2 rounded-lg bg-slate-900/60 border border-slate-800">
              <div className="text-[11px] text-slate-400">DNS &amp; TLS Cert</div>
              <div className="font-mono font-semibold text-slate-200 mt-0.5 truncate">
                {result.threat_intel.dns_tls?.status === "resolved"
                  ? `${result.threat_intel.dns_tls.resolved_ips?.[0] ?? "Resolved"}${
                      result.threat_intel.dns_tls.tls?.valid
                        ? ` · TLS ${result.threat_intel.dns_tls.tls.days_remaining ?? "?"}d`
                        : ""
                    }`
                  : result.threat_intel.dns_tls?.status ?? "unchecked"}
              </div>
            </div>

            {/* Google Safe Browsing (S1) */}
            <div className="px-3 py-2 rounded-lg bg-slate-900/60 border border-slate-800">
              <div className="text-[11px] text-slate-400">Google Safe Browsing</div>
              <div
                className={`font-semibold mt-0.5 ${
                  result.threat_intel.google_safe_browsing?.status === "threat"
                    ? "text-red-400"
                    : result.threat_intel.google_safe_browsing?.status === "safe"
                    ? "text-emerald-400"
                    : "text-slate-400"
                }`}
              >
                {!result.threat_intel.google_safe_browsing?.configured
                  ? "API Key Not Set"
                  : result.threat_intel.google_safe_browsing.status === "threat"
                  ? `Threat (${result.threat_intel.google_safe_browsing.matches?.join(", ") || "Flagged"})`
                  : result.threat_intel.google_safe_browsing.status === "safe"
                  ? "Clean / No Match"
                  : "Unavailable"}
              </div>
            </div>

            {/* VirusTotal (S2) */}
            <div className="px-3 py-2 rounded-lg bg-slate-900/60 border border-slate-800">
              <div className="text-[11px] text-slate-400">VirusTotal Engines</div>
              <div
                className={`font-semibold mt-0.5 ${
                  result.threat_intel.virustotal?.status === "malicious"
                    ? "text-red-400"
                    : result.threat_intel.virustotal?.status === "clean"
                    ? "text-emerald-400"
                    : "text-slate-400"
                }`}
              >
                {!result.threat_intel.virustotal?.configured
                  ? "API Key Not Set"
                  : result.threat_intel.virustotal.status === "malicious"
                  ? `${result.threat_intel.virustotal.malicious} Malicious`
                  : result.threat_intel.virustotal.status === "clean"
                  ? `Clean (${result.threat_intel.virustotal.harmless ?? 0} safe)`
                  : result.threat_intel.virustotal.status ?? "Unknown"}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ── Actions Footer: Shareable Link (U7) + Feedback Loop (A4) ── */}
      <div className="pt-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-slate-400">Think this verdict is wrong?</span>
          <button
            type="button"
            disabled={feedbackState === "sending" || feedbackState === "sent"}
            onClick={() => submitFeedback(isPhishing ? "Legitimate" : "Phishing")}
            className="text-xs px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 disabled:opacity-50 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            {isPhishing ? "Report as Safe" : "Report as Phishing"}
          </button>
          {feedbackMsg && (
            <span
              role="status"
              className={`text-xs ${
                feedbackState === "error" ? "text-red-400" : "text-emerald-400"
              }`}
            >
              {feedbackMsg}
            </span>
          )}
        </div>

        <button
          type="button"
          onClick={copyShareLink}
          className="text-xs px-3 py-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-800 text-slate-200 border border-slate-700 transition-colors self-start sm:self-auto focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          {copied ? "✓ Link Copied" : "Copy Share Link"}
        </button>
      </div>
    </section>
  );
}
