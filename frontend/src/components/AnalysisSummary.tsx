"use client";

import { PredictionResult } from "@/types/prediction";

interface Props {
  result: PredictionResult;
}

export default function AnalysisSummary({ result }: Props) {
  const isPhishing = result.prediction_class === 1;
  const confidence = result.confidence;

  // Filter top contributing features from SHAP reasons
  const topRisks = (result.reasons || [])
    .filter((r) => r.shap_value > 0)
    .slice(0, 3)
    .map((r) => r.feature.replace(/_/g, " "));

  const topSafeties = (result.reasons || [])
    .filter((r) => r.shap_value < 0)
    .slice(0, 3)
    .map((r) => r.feature.replace(/_/g, " "));

  let summaryParagraph = "";

  if (isPhishing) {
    const riskText =
      topRisks.length > 0
        ? `The classification is primarily triggered by anomalous indicators including ${topRisks.join(
            ", "
          )}, which deviate strongly from legitimate domain baselines and indicate potential credential harvesting or deceptive URL construction.`
        : `Multiple structural and lexical anomalies were detected that strongly correlate with phishing patterns.`;

    summaryParagraph = `This URL has been classified as **Phishing** with **${confidence}% confidence** by the Random Forest & XGBoost voting ensemble. ${riskText}`;
  } else {
    const safeText =
      topSafeties.length > 0
        ? `The model verified trusted lexical patterns based on favorable signals such as ${topSafeties.join(
            ", "
          )}, showing no evidence of brand misuse, deceptive subdomains, or suspicious keyword stuffing.`
        : `The domain structure, length, and token distributions align closely with legitimate web standards.`;

    const transportNote =
      result.protocol_status === "insecure"
        ? " While the domain itself is structurally legitimate, please note that it operates over unencrypted HTTP."
        : "";

    summaryParagraph = `This URL has been verified as **Legitimate (Safe)** with **${confidence}% confidence** by the ensemble model. ${safeText}${transportNote}`;
  }

  // Helper to render bold markdown syntax (**text**) into JSX
  const renderFormattedText = (text: string) => {
    const parts = text.split(/(\*\*.*?\*\*)/g);
    return parts.map((part, i) => {
      if (part.startsWith("**") && part.endsWith("**")) {
        return (
          <strong key={i} className="text-white font-semibold">
            {part.slice(2, -2)}
          </strong>
        );
      }
      return <span key={i}>{part}</span>;
    });
  };

  return (
    <div
      className={`rounded-xl p-5 border transition-all ${
        isPhishing
          ? "bg-red-950/20 border-red-500/30 text-slate-200"
          : "bg-emerald-950/20 border-emerald-500/30 text-slate-200"
      }`}
    >
      <div className="flex items-center gap-2 mb-2">
        <span
          className={`w-2 h-2 rounded-full ${
            isPhishing ? "bg-red-400 animate-pulse" : "bg-emerald-400"
          }`}
        />
        <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300">
          Reasoning & Decision Summary
        </h3>
      </div>
      <p className="text-xs sm:text-sm leading-relaxed text-slate-300">
        {renderFormattedText(summaryParagraph)}
      </p>
    </div>
  );
}
