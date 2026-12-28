# PhishGuard Chrome Extension — Privacy Policy

**Last Updated:** November 2026

## 1. Overview
PhishGuard is a real-time phishing URL detection browser extension powered by a Random Forest + XGBoost machine learning ensemble. Your privacy is central to how PhishGuard operates.

## 2. What Data Is Processed
- **Visited or manually scanned URLs:** When auto-scan is enabled or when you manually scan a page/link, the URL string is sent to the configured PhishGuard analysis API endpoint (`apiUrl` in Extension Settings) solely to compute phishing risk scores and SHAP feature explanations.
- **Anonymous structural DOM counts (v1.1.0+):** When enabled in Extension Settings, PhishGuard computes 8 numeric structural metrics from the page DOM (form count, hidden/password field count, iframe count, external resource ratio, external form action, favicon mismatch, and title-brand mismatch indicator).
- **No page content or credentials:** PhishGuard **never** reads, collects, or transmits form input values, typed text, passwords, cookies, authentication tokens, full HTML bodies, or personal identity information.

## 3. Local Browser Storage
- **Session Cache (`chrome.storage.session`):** Recent URL verdicts are cached temporarily (1 hour) in memory to avoid redundant API calls and automatically cleared when the browser session ends.
- **Scan History (`chrome.storage.local`):** Up to the last 50 scanned URLs and verdicts are stored locally on your device so you can review them in the popup. You can clear this anytime via **Clear** in the History tab.
- **User Settings (`chrome.storage.sync`):** Your preferences (API URL, auto-scan toggle, banner toggle, notification toggle, domain whitelist) are stored in Chrome sync storage.

## 4. Data Sharing & Third Parties
- PhishGuard does not sell, rent, or share user data with advertisers or third-party data brokers.
- Optional user-submitted false positive / false negative feedback is only sent when explicitly triggered.

## 5. Contact
For questions or privacy requests, open an issue in the PhishGuard project repository.
