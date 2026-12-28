import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = {
  title: "Privacy Policy — PhishGuard",
  description: "Privacy Policy for the PhishGuard Web Application and Chrome Extension.",
};

export default function PrivacyPolicyPage() {
  return (
    <main className="min-h-screen bg-grid-pattern text-slate-100 py-12 px-4">
      <div className="max-w-3xl mx-auto card-clean rounded-2xl p-6 sm:p-10 space-y-6">
        <div className="flex items-center justify-between gap-4 border-b border-slate-800 pb-5">
          <div>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">
              PhishGuard Privacy Policy
            </h1>
            <p className="text-xs text-slate-400 mt-1">Last updated: December 2026</p>
          </div>
          <Link
            href="/"
            className="text-xs font-semibold px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
          >
            ← Back to Scanner
          </Link>
        </div>

        <section className="space-y-2 text-sm text-slate-300 leading-relaxed">
          <h2 className="text-base font-bold text-white">1. Overview</h2>
          <p>
            PhishGuard provides real-time phishing URL detection powered by a Random Forest and XGBoost machine
            learning ensemble with SHAP explainability. We minimize data collection and process only the URLs
            necessary to evaluate phishing risk.
          </p>
        </section>

        <section className="space-y-2 text-sm text-slate-300 leading-relaxed">
          <h2 className="text-base font-bold text-white">2. Information Processed</h2>
          <ul className="list-disc pl-5 space-y-1.5">
            <li>
              <strong className="text-white">Scanned URLs:</strong> When auto-scan is enabled in the Chrome
              Extension or when you manually scan a link, the URL string is sent over HTTPS to the configured
              PhishGuard API endpoint (<code className="font-mono text-xs text-blue-300">phishguard-backend-pxqj.onrender.com</code>)
              solely to compute phishing risk probabilities and SHAP feature attributions.
            </li>
            <li>
              <strong className="text-white">Anonymous Structural DOM Metrics (Optional M2):</strong> When enabled in
              Extension v1.1.0+ Settings, the extension computes 8 numeric structural indicators locally in your
              browser (form count, hidden/password input count, iframe count, external resource ratio, external form
              action flag, favicon mismatch, and title-brand mismatch indicator).
            </li>
            <li>
              <strong className="text-white">No Page Content or Credentials:</strong> PhishGuard does{" "}
              <strong className="text-white">not</strong> read, collect, or transmit form input values, typed text,
              passwords, authentication tokens, cookies, full HTML bodies, or personal identity data.
            </li>
            <li>
              <strong className="text-white">Optional User Feedback:</strong> When you explicitly click{" "}
              <em>Report as Safe</em> or <em>Report as Phishing</em>, the submitted URL and label correction
              are logged to improve model accuracy.
            </li>
          </ul>
        </section>

        <section className="space-y-2 text-sm text-slate-300 leading-relaxed">
          <h2 className="text-base font-bold text-white">3. Local Browser Storage</h2>
          <ul className="list-disc pl-5 space-y-1.5">
            <li>
              <strong className="text-white">Session Cache (chrome.storage.session):</strong> Temporary 1-hour
              verdict cache kept in memory and cleared when the browser closes.
            </li>
            <li>
              <strong className="text-white">Scan History (chrome.storage.local / localStorage):</strong> Stores
              recent scanned URLs locally on your device so you can review or clear them anytime.
            </li>
            <li>
              <strong className="text-white">Extension Preferences (chrome.storage.sync):</strong> Stores your
              auto-scan toggle, banner/notification preferences, domain whitelist, and API settings.
            </li>
          </ul>
        </section>

        <section className="space-y-2 text-sm text-slate-300 leading-relaxed">
          <h2 className="text-base font-bold text-white">4. Data Sharing &amp; Security</h2>
          <p>
            PhishGuard does not sell, rent, or transfer user browsing data to advertisers, data brokers, or
            unrelated third parties. Local loopback addresses (<code className="font-mono text-xs">localhost</code>,{" "}
            <code className="font-mono text-xs">127.0.0.1</code>) and user-whitelisted domains are skipped from
            automatic scanning.
          </p>
        </section>

        <section className="space-y-2 text-sm text-slate-300 leading-relaxed">
          <h2 className="text-base font-bold text-white">5. Contact</h2>
          <p>
            For privacy questions or deletion requests, please open an issue at{" "}
            <a
              href="https://github.com/PoornachandranNC/phishguard/issues"
              target="_blank"
              rel="noreferrer"
              className="text-blue-400 hover:underline"
            >
              github.com/PoornachandranNC/phishguard
            </a>
            .
          </p>
        </section>
      </div>
    </main>
  );
}
