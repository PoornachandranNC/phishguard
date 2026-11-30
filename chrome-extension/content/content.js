/**
 * content.js — PhishGuard Content Script
 * Injected into every http/https page.
 * Listens for warning injection requests from the background worker.
 * (The actual banner injection is done by background.js via scripting API,
 *  this script handles link hover-scanning in future phases.)
 */

// No-op sentinel so the content script is registered.
// The background service worker handles banner injection via chrome.scripting.executeScript.
console.debug("[PhishGuard] Content script loaded on:", location.hostname);
