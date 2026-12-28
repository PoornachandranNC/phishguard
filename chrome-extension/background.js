/**
 * background.js — PhishGuard Service Worker (Manifest V3)
 * 
 * Responsibilities:
 *  - Listen for tab updates and auto-scan the URL
 *  - Cache results in chrome.storage.session
 *  - Update toolbar icon badge (green ✓ / red ✗)
 *  - Inject warning overlay into phishing pages
 *  - Handle context-menu link checking
 *  - Expose message API for popup and content scripts
 */

// ── Config ────────────────────────────────────────────────────────────────────
const API_URL_DEFAULT = "https://phishguard-backend-pxqj.onrender.com";
const CACHE_TTL_MS    = 60 * 60 * 1000; // 1 hour

// ── Helpers ───────────────────────────────────────────────────────────────────
async function getSettings() {
  return new Promise(resolve => {
    chrome.storage.sync.get(
      {
        apiUrl: API_URL_DEFAULT,
        apiKey: "",
        autoScan: true,
        showBanner: true,
        showNotif: true,
        sendDomFeatures: true,
        sensitivity: "normal",
        whitelist: [],
      },
      resolve
    );
  });
}

async function getCachedResult(url) {
  return new Promise(resolve => {
    chrome.storage.session.get(url, data => {
      const entry = data[url];
      if (entry && Date.now() - entry.ts < CACHE_TTL_MS) {
        resolve(entry.result);
      } else {
        resolve(null);
      }
    });
  });
}

async function setCachedResult(url, result) {
  return new Promise(resolve => {
    chrome.storage.session.set({ [url]: { result, ts: Date.now() } }, resolve);
  });
}

// ── M2: Extract anonymous structural DOM counts inside active tab ─────────────
async function extractDomMetricsInTab(tabId) {
  if (!tabId) return null;
  try {
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        const BRANDS = [
          "paypal","microsoft","google","gmail","outlook","hotmail","office365",
          "onedrive","apple","icloud","itunes","facebook","instagram","whatsapp",
          "linkedin","snapchat","tiktok","discord","telegram","amazon","flipkart",
          "ebay","shopify","paytm","phonepe","gpay","googlepay","stripe","hdfc",
          "icici","axis","kotak","bankofamerica","wellsfargo","citibank","hsbc",
          "github","gitlab","dropbox","adobe","cloudflare","netflix","spotify",
          "fedex","binance","coinbase","metamask"
        ];
        const pageUrl = window.location.href;
        const pageHost = (window.location.hostname || "").toLowerCase();
        const rootDomain = (h) => {
          const parts = (h || "").toLowerCase().split(".").filter(Boolean);
          return parts.length >= 2 ? parts.slice(-2).join(".") : (parts[0] || "");
        };
        const pageRoot = rootDomain(pageHost);
        const isExt = (ref) => {
          if (!ref) return false;
          const r = String(ref).trim();
          if (/^(#|data:|javascript:|mailto:|tel:|blob:)/i.test(r)) return false;
          try {
            const u = new URL(r, pageUrl);
            if (u.protocol !== "http:" && u.protocol !== "https:") return false;
            const targetRoot = rootDomain(u.hostname);
            return Boolean(targetRoot && pageRoot && targetRoot !== pageRoot);
          } catch (_) {
            return false;
          }
        };

        const forms = Array.from(document.querySelectorAll("form"));
        const pwInputs = document.querySelectorAll('input[type="password"]').length;
        const hiddenInputs = document.querySelectorAll('input[type="hidden"]').length;
        const iframes = document.querySelectorAll("iframe").length;

        const extFormAction = forms.some(f => isExt(f.getAttribute("action"))) ? 1 : 0;

        const resNodes = [
          ...Array.from(document.querySelectorAll("script[src]")).map(el => el.getAttribute("src")),
          ...Array.from(document.querySelectorAll("img[src]")).map(el => el.getAttribute("src")),
          ...Array.from(document.querySelectorAll('link[href]:not([rel*="icon"])')).map(el => el.getAttribute("href")),
        ].filter(Boolean);
        const extResCount = resNodes.filter(isExt).length;
        const extResRatio = resNodes.length > 0 ? Number((extResCount / resNodes.length).toFixed(4)) : 0;

        const icons = Array.from(document.querySelectorAll('link[rel*="icon"][href]')).map(el => el.getAttribute("href"));
        const pageStem = pageRoot.split(".")[0] || "";
        let faviconMismatch = 0;
        if (icons.length > 0) {
          let hasFirstParty = false;
          let hasExt = false;
          for (const href of icons) {
            if (!isExt(href)) {
              hasFirstParty = true;
              break;
            }
            try {
              const u = new URL(href, pageUrl);
              if (pageStem.length >= 4 && u.hostname.toLowerCase().includes(pageStem)) {
                hasFirstParty = true;
                break;
              }
            } catch (_) {}
            hasExt = true;
          }
          if (hasExt && !hasFirstParty) faviconMismatch = 1;
        }

        const title = (document.title || "").toLowerCase();
        let titleBrandMismatch = 0;
        if (title && pageRoot) {
          for (const b of BRANDS) {
            const rx = new RegExp(`(^|[^a-z0-9])${b}([^a-z0-9]|$)`, "i");
            if (rx.test(title) && !pageHost.includes(b)) {
              titleBrandMismatch = 1;
              break;
            }
          }
        }

        return {
          DOM_Form_Count: Math.min(forms.length, 50),
          DOM_Password_Input_Count: Math.min(pwInputs, 20),
          DOM_Hidden_Input_Count: Math.min(hiddenInputs, 100),
          DOM_Iframe_Count: Math.min(iframes, 50),
          DOM_External_Form_Action: extFormAction,
          DOM_External_Resource_Ratio: extResRatio,
          DOM_Favicon_Mismatch: faviconMismatch,
          DOM_Title_Brand_Mismatch: titleBrandMismatch,
        };
      },
    });
    return result || null;
  } catch (_) {
    return null;
  }
}

// ── Core: Call PhishGuard API ─────────────────────────────────────────────────
async function analyzeUrl(url, tabId = null) {
  const cached = await getCachedResult(url);
  if (cached) return { ...cached, cached: true };

  const { apiUrl, apiKey, sendDomFeatures } = await getSettings();
  const headers = { "Content-Type": "application/json" };
  if (apiKey && apiKey.trim()) {
    headers["X-API-Key"] = apiKey.trim();
  }
  const payload = { url };
  if (tabId && sendDomFeatures) {
    const domFeatures = await extractDomMetricsInTab(tabId);
    if (domFeatures) payload.dom_features = domFeatures;
  }

  const res = await fetch(`${apiUrl}/predict`, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });

  if (!res.ok) throw new Error(`API error ${res.status}`);
  const result = await res.json();
  await setCachedResult(url, result);

  // Persist to history (last 50 entries)
  const { history = [] } = await chrome.storage.local.get("history");
  history.unshift({ url, result, ts: Date.now() });
  if (history.length > 50) history.pop();
  await chrome.storage.local.set({ history });

  return result;
}

// ── Toolbar badge ─────────────────────────────────────────────────────────────
async function updateBadge(tabId, result) {
  const isPhishing = result.prediction_class === 1;
  const confidence = Math.round(result.confidence);

  await chrome.action.setBadgeBackgroundColor({
    tabId,
    color: isPhishing ? "#ef4444" : "#10b981",
  });
  await chrome.action.setBadgeText({
    tabId,
    text: isPhishing ? "⚠" : "✓",
  });
  await chrome.action.setTitle({
    tabId,
    title: `PhishGuard: ${result.prediction} (${confidence}% confidence)`,
  });
}

async function clearBadge(tabId) {
  await chrome.action.setBadgeText({ tabId, text: "" });
  await chrome.action.setTitle({ tabId, title: "PhishGuard — Click to scan this page" });
}

// ── Inject warning banner into phishing pages ─────────────────────────────────
async function injectWarningBanner(tabId, result) {
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      func: (prediction, confidence, phishProb) => {
        // Avoid double-injection
        if (document.getElementById("phishguard-warning-banner")) return;

        const banner = document.createElement("div");
        banner.id = "phishguard-warning-banner";
        banner.style.cssText = `
          position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;
          background: linear-gradient(135deg, #7f1d1d, #991b1b);
          color: white; padding: 12px 20px;
          font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
          font-size: 14px; display: flex; align-items: center; gap: 12px;
          box-shadow: 0 4px 20px rgba(0,0,0,0.5); border-bottom: 2px solid #ef4444;
        `;

        banner.innerHTML = `
          <span style="font-size:22px">🛡️</span>
          <div style="flex:1">
            <strong style="font-size:15px">⚠️ PhishGuard Warning: Phishing Site Detected</strong><br>
            <span style="opacity:0.85">This page has been flagged as a phishing attempt 
            (${phishProb}% phishing probability). Do not enter passwords or personal information.</span>
          </div>
          <button id="phishguard-dismiss" style="
            background:rgba(255,255,255,0.15); border:1px solid rgba(255,255,255,0.3);
            color:white; padding:6px 14px; border-radius:6px; cursor:pointer; font-size:13px;
            transition: background 0.2s;
          ">Dismiss</button>
        `;

        document.body.insertBefore(banner, document.body.firstChild);
        document.getElementById("phishguard-dismiss").onclick = () => banner.remove();
      },
      args: [
        result.prediction,
        Math.round(result.confidence),
        Math.round(result.phishing_probability * 100),
      ],
    });
  } catch (err) {
    console.warn("[PhishGuard] Could not inject banner:", err.message);
  }
}

// ── Auto-scan on tab navigation ───────────────────────────────────────────────
async function handleTabUpdate(tabId, url) {
  const { autoScan, showBanner, whitelist } = await getSettings();
  if (!autoScan) return;

  // Skip extension pages, chrome:// urls, blank pages
  if (!url || !url.startsWith("http")) {
    await clearBadge(tabId);
    return;
  }

  // Skip local loopback & whitelisted domains
  try {
    const hostname = new URL(url).hostname;
    if (hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1") {
      await clearBadge(tabId);
      return;
    }
    if (whitelist.some(w => hostname === w || hostname.endsWith(`.${w}`))) return;
  } catch (_) {}

  try {
    const result = await analyzeUrl(url, tabId);
    await updateBadge(tabId, result);

    // Store result for popup to read
    await chrome.storage.session.set({ [`tab_${tabId}`]: result });

    // Inject warning banner if phishing and enabled
    if (result.prediction_class === 1 && showBanner) {
      await injectWarningBanner(tabId, result);
    }
  } catch (err) {
    console.warn("[PhishGuard] Scan failed:", err.message);
    await clearBadge(tabId);
  }
}

// ── Tab event listeners ───────────────────────────────────────────────────────
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    handleTabUpdate(tabId, tab.url);
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await chrome.tabs.get(tabId);
  if (tab.url?.startsWith("http")) {
    // Try to restore badge from session cache
    const cached = await getCachedResult(tab.url);
    if (cached) await updateBadge(tabId, cached);
  }
});

// ── Context menu: right-click link check ─────────────────────────────────────
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "phishguard-check-link",
    title: "🛡️ Check this link with PhishGuard",
    contexts: ["link"],
  });
  chrome.contextMenus.create({
    id: "phishguard-check-page",
    title: "🛡️ Scan this page with PhishGuard",
    contexts: ["page"],
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const url = info.linkUrl || info.pageUrl;
  if (!url) return;

  const { showBanner, showNotif } = await getSettings();

  if (showNotif) {
    chrome.notifications.create(`scan-${Date.now()}`, {
      type: "basic",
      iconUrl: "icons/icon48.png",
      title: "PhishGuard Scanning...",
      message: `Analyzing: ${url.slice(0, 60)}...`,
    });
  }

  try {
    const result = await analyzeUrl(url);
    const isPhishing = result.prediction_class === 1;

    if (showNotif) {
      chrome.notifications.create(`result-${Date.now()}`, {
        type: "basic",
        iconUrl: "icons/icon48.png",
        title: `PhishGuard: ${result.prediction}`,
        message: `${url.slice(0, 60)}\nConfidence: ${Math.round(result.confidence)}%${
          isPhishing ? "\n⚠️ Do NOT visit this link!" : "\n✅ Looks safe"
        }`,
        priority: isPhishing ? 2 : 0,
      });
    }

    if (isPhishing && info.linkUrl && tab?.id && showBanner) {
      await injectWarningBanner(tab.id, result);
    }
  } catch (err) {
    if (showNotif) {
      chrome.notifications.create(`err-${Date.now()}`, {
        type: "basic",
        iconUrl: "icons/icon48.png",
        title: "PhishGuard: Scan Failed",
        message: err.message,
      });
    }
  }
});

// ── Message API for popup ─────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "ANALYZE_URL") {
    analyzeUrl(msg.url, msg.tabId || null)
      .then(result => sendResponse({ ok: true, result }))
      .catch(err => sendResponse({ ok: false, error: err.message }));
    return true; // keep channel open for async
  }

  if (msg.type === "GET_TAB_RESULT") {
    chrome.storage.session.get(`tab_${msg.tabId}`, data => {
      sendResponse({ result: data[`tab_${msg.tabId}`] || null });
    });
    return true;
  }

  if (msg.type === "GET_HISTORY") {
    chrome.storage.local.get("history", data => {
      sendResponse({ history: data.history || [] });
    });
    return true;
  }

  if (msg.type === "CLEAR_HISTORY") {
    chrome.storage.local.set({ history: [] }, () => sendResponse({ ok: true }));
    return true;
  }
});
