/**
 * popup.js — PhishGuard Extension Popup Logic
 * Handles: current-tab auto-result, manual URL scan, history view, settings nav
 */

const API_URL_DEFAULT     = "https://phishguard-backend-pxqj.onrender.com";
const WEB_APP_URL_DEFAULT = "https://phishguard-phi-green.vercel.app";

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// ── DOM refs ──────────────────────────────────────────────────────────────────
const $ = id => document.getElementById(id);
const viewScan     = $("view-scan");
const viewHistory  = $("view-history");
const urlInput     = $("url-input");
const btnScan      = $("btn-scan");
const btnHistory   = $("btn-history");
const btnSettings  = $("btn-settings");
const btnBack      = $("btn-back-from-history");
const btnClearHist = $("btn-clear-history");
const currentUrlText = $("current-url-text");
const stateLoading = $("state-loading");
const stateError   = $("state-error");
const errorMsg     = $("error-msg");
const resultCard   = $("result-card");

// ── View switcher ─────────────────────────────────────────────────────────────
function showView(name) {
  viewScan.classList.toggle("active", name === "scan");
  viewHistory.classList.toggle("active", name === "history");
  viewScan.classList.toggle("hidden", name !== "scan");
  viewHistory.classList.toggle("hidden", name !== "history");
}

// ── State helpers ─────────────────────────────────────────────────────────────
function setState(state) {
  stateLoading.classList.toggle("hidden", state !== "loading");
  stateError.classList.toggle("hidden",   state !== "error");
  resultCard.classList.toggle("hidden",   state !== "result");
}

// ── Render result ─────────────────────────────────────────────────────────────
function renderResult(result, url) {
  const isPhishing  = result.prediction_class === 1;
  const phishPct    = (result.phishing_probability   * 100).toFixed(1);
  const legitPct    = (result.legitimate_probability * 100).toFixed(1);

  // Verdict banner
  const banner = $("verdict-banner");
  banner.className = `verdict-banner ${isPhishing ? "phishing" : "legit"}`;
  $("verdict-icon").textContent = isPhishing ? "🚨" : "✅";
  $("verdict-label").textContent = isPhishing ? "⚠️ Phishing Detected" : "✅ Legitimate Site";
  $("verdict-sub").textContent   = `${result.confidence.toFixed(1)}% confidence · Model V${result.version ?? 3}`;

  // Probability bars (animate after render)
  $("pct-phish").textContent = `${phishPct}%`;
  $("pct-legit").textContent = `${legitPct}%`;
  setTimeout(() => {
    $("bar-phish").style.width = `${phishPct}%`;
    $("bar-legit").style.width = `${legitPct}%`;
  }, 50);

  // SHAP reasons
  const reasons = (result.reasons || []).slice(0, 5);
  const reasonsList = $("reasons-list");
  reasonsList.innerHTML = "";
  if (reasons.length) {
    reasons.forEach(r => {
      const li = document.createElement("li");
      const isRisk = r.impact === "phishing" || r.impact === "increases_risk";
      const impact = isRisk ? "🔴" : "🟢";
      li.innerHTML = `
        <span class="reason-impact">${impact}</span>
        <span class="reason-name">${escapeHtml(r.feature.replace(/_/g, " "))}</span>
        <span class="reason-val">${r.shap_value > 0 ? "+" : ""}${Number(r.shap_value).toFixed(3)}</span>
      `;
      reasonsList.appendChild(li);
    });
    $("reasons-section").classList.remove("hidden");
  } else {
    $("reasons-section").classList.add("hidden");
  }

  // Meta chips
  $("meta-protocol").textContent = result.protocol_security ?? "—";
  $("meta-ms").textContent = `${result.inference_ms ?? "—"}ms`;
  const cachedChip = $("meta-cached");
  if (result.cached) cachedChip.classList.remove("hidden");
  else cachedChip.classList.add("hidden");

  // Full analysis link (opens the web app)
  const fullBtn = $("btn-full-analysis");
  chrome.storage.sync.get({ apiUrl: API_URL_DEFAULT, webAppUrl: "" }, ({ apiUrl, webAppUrl }) => {
    const webApp = (webAppUrl && webAppUrl.trim())
      ? webAppUrl.trim().replace(/\/+$/, "")
      : (apiUrl.includes(":5000") ? apiUrl.replace(":5000", ":3000") : WEB_APP_URL_DEFAULT);
    const encoded = encodeURIComponent(url);
    fullBtn.href = `${webApp}?url=${encoded}`;
  });

  setState("result");
}

// ── Scan a URL ────────────────────────────────────────────────────────────────
let currentTabUrl = "";

async function scanUrl(url) {
  if (!url || !url.trim()) return;
  setState("loading");
  btnScan.disabled = true;

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const tabId = tab && tab.url && tab.url.trim() === url.trim() ? tab.id : null;
    const result = await new Promise((resolve, reject) => {
      chrome.runtime.sendMessage({ type: "ANALYZE_URL", url: url.trim(), tabId }, res => {
        if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
        if (!res || !res.ok) return reject(new Error(res?.error || "Unknown error"));
        resolve(res.result);
      });
    });
    renderResult(result, url.trim());
  } catch (err) {
    errorMsg.textContent = err.message;
    setState("error");
  } finally {
    btnScan.disabled = false;
  }
}

// ── Load current tab result on popup open ─────────────────────────────────────
async function loadCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;

  currentTabUrl = tab.url ?? "";
  currentUrlText.textContent = currentTabUrl || "—";

  if (!currentTabUrl.startsWith("http")) {
    currentUrlText.textContent = "Extension / local page (no scan)";
    return;
  }

  // Try to get result already computed by background worker
  const result = await new Promise(resolve => {
    chrome.runtime.sendMessage({ type: "GET_TAB_RESULT", tabId: tab.id }, res => {
      resolve(res?.result || null);
    });
  });

  if (result) {
    renderResult(result, currentTabUrl);
  }
  // If no cached result, user clicks Scan
}

// ── History ───────────────────────────────────────────────────────────────────
function formatTs(ts) {
  const d = new Date(ts);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

async function loadHistory() {
  const { history = [] } = await new Promise(resolve => {
    chrome.runtime.sendMessage({ type: "GET_HISTORY" }, res => resolve(res));
  });

  const list = $("history-list");
  const empty = $("history-empty");
  list.innerHTML = "";

  if (!history.length) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  history.forEach(({ url, result, ts }) => {
    const li = document.createElement("li");
    li.className = "history-item";
    const isPhishing = result.prediction_class === 1;
    li.innerHTML = `
      <div class="history-verdict ${isPhishing ? "phishing" : "legit"}">
        ${isPhishing ? "⚠️ Phishing" : "✅ Legitimate"} · ${Number(result.confidence).toFixed(1)}%
      </div>
      <div class="history-url">${escapeHtml(url)}</div>
      <div class="history-ts">${escapeHtml(formatTs(ts))}</div>
    `;
    li.addEventListener("click", () => {
      urlInput.value = url;
      showView("scan");
      renderResult(result, url);
    });
    list.appendChild(li);
  });
}

// ── Event Listeners ───────────────────────────────────────────────────────────
btnScan.addEventListener("click", () => {
  const url = urlInput.value.trim() || currentTabUrl;
  scanUrl(url);
});

urlInput.addEventListener("keydown", e => {
  if (e.key === "Enter") btnScan.click();
});

btnHistory.addEventListener("click", () => {
  showView("history");
  loadHistory();
});

btnBack.addEventListener("click", () => showView("scan"));

btnClearHist.addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "CLEAR_HISTORY" }, () => loadHistory());
});

btnSettings.addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

// ── Init ──────────────────────────────────────────────────────────────────────
showView("scan");
loadCurrentTab();
