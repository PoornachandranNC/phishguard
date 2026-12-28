const DEFAULT = {
  apiUrl: "https://phishguard-backend-pxqj.onrender.com",
  webAppUrl: "https://phishguard-phi-green.vercel.app",
  apiKey: "",
  autoScan: true,
  showBanner: true,
  showNotif: true,
  sendDomFeatures: true,
  whitelist: [],
};

chrome.storage.sync.get(DEFAULT, (prefs) => {
  document.getElementById("api-url").value = prefs.apiUrl;
  document.getElementById("webapp-url").value = prefs.webAppUrl || "";
  document.getElementById("api-key").value = prefs.apiKey || "";
  document.getElementById("auto-scan").checked = prefs.autoScan;
  document.getElementById("show-banner").checked = prefs.showBanner;
  document.getElementById("show-notif").checked = prefs.showNotif;
  document.getElementById("send-dom-features").checked = prefs.sendDomFeatures !== false;
  document.getElementById("whitelist").value = (prefs.whitelist || []).join("\n");
});

document.getElementById("save-btn").addEventListener("click", () => {
  const whitelist = document
    .getElementById("whitelist")
    .value.split("\n")
    .map((s) => s.trim())
    .filter(Boolean);

  chrome.storage.sync.set(
    {
      apiUrl: document.getElementById("api-url").value.trim() || DEFAULT.apiUrl,
      webAppUrl: document.getElementById("webapp-url").value.trim(),
      apiKey: document.getElementById("api-key").value.trim(),
      autoScan: document.getElementById("auto-scan").checked,
      showBanner: document.getElementById("show-banner").checked,
      showNotif: document.getElementById("show-notif").checked,
      sendDomFeatures: document.getElementById("send-dom-features").checked,
      whitelist,
    },
    () => {
      const toast = document.getElementById("toast");
      toast.classList.add("show");
      setTimeout(() => toast.classList.remove("show"), 2500);
    }
  );
});
