// background.js — Manifest V3 service worker.
// Keeps a per-tab snapshot of the latest detection state, updates the toolbar
// badge, and (when enabled) runs a gated VirusTotal lookup automatically for
// risky sites so the result can be surfaced in the icon's hover tooltip.

importScripts("reputation.js");

const tabState = {};
const tabReputation = {}; // tabId -> { band, domain } cached for tooltip text

const REP_BAND_WORD = {
  low: "Low risk",
  medium: "Medium risk",
  high: "High risk",
  extreme: "Extremely high risk",
  unknown: "Unknown"
};

// Builds the hover tooltip text, folding in a reputation result when present.
function buildTooltip(state, repBand) {
  const risk = state.risk;
  const localPart = (() => {
    if (risk && risk.band === "high") return "LinkLens — HIGH local risk";
    if (risk && risk.band === "elevated") return "LinkLens — elevated local risk";
    if (state.status === "warning") return "LinkLens — warning";
    return "LinkLens — no notable risk signals";
  })();
  if (repBand) {
    return `${localPart} · VirusTotal: ${REP_BAND_WORD[repBand] || repBand}`;
  }
  return localPart + " (click to review)";
}

// Fire a gated auto-check, then refresh the tooltip with the reputation band.
async function maybeAutoCheck(tabId, state) {
  try {
    const risk = state.risk;
    const localBand = risk ? risk.band : "low";
    const domain = state.domain;
    if (!domain) return;
    const out = await Reputation.autoCheckIfRisky(domain, localBand);
    if (out && out.result) {
      tabReputation[tabId] = { band: out.result.band, domain };
      chrome.action.setTitle({ tabId, title: buildTooltip(state, out.result.band) });
    }
  } catch (e) {
    // Never let an auto-check failure affect the rest of the worker.
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message && message.type === "LAG_STATE" && sender.tab) {
    const tabId = sender.tab.id;
    tabState[tabId] = message.state;

    const risk = message.state.risk;
    const band = risk ? risk.band : (message.state.status === "warning" ? "high" : "low");

    // Badge reflects the risk band.
    const badge = band === "high" ? "!" : band === "elevated" ? "•" : "";
    const color = band === "high" ? "#d8442f" : "#d8852f";
    chrome.action.setBadgeText({ tabId, text: badge });
    chrome.action.setBadgeBackgroundColor({ tabId, color });

    // Initial tooltip (local signals only). A reputation band, if obtained
    // via auto-check below, will replace this asynchronously.
    const cachedRep = tabReputation[tabId];
    const repBand = cachedRep && cachedRep.domain === message.state.domain ? cachedRep.band : null;
    chrome.action.setTitle({ tabId, title: buildTooltip(message.state, repBand) });

    // Run a gated auto-check (no-op unless enabled, opted-in, and site is risky).
    maybeAutoCheck(tabId, message.state);

    sendResponse({ ok: true });
    return true;
  }

  if (message && message.type === "LAG_GET_STATE") {
    const tabId = message.tabId;
    sendResponse({ state: tabState[tabId] || null });
    return true;
  }

  // Explicit, user-initiated reputation check for one link (from the hover
  // tooltip's "Check security" button). Bypasses the risky-site gate because
  // the user asked for it, but still respects key presence, cache, and limits.
  if (message && message.type === "LAG_CHECK_LINK") {
    (async () => {
      try {
        const enabled = await Reputation.isEnabled();
        if (!enabled) { sendResponse({ status: "unavailable" }); return; }
        const out = await Reputation.checkReputation(message.domain, {});
        sendResponse({ status: "done", result: out.result, cached: out.cached });
      } catch (e) {
        sendResponse({ status: "error", message: e.message || "Lookup failed." });
      }
    })();
    return true; // keep the message channel open for the async response
  }
});

// Clean up state when tabs close to avoid unbounded growth.
chrome.tabs.onRemoved.addListener((tabId) => {
  delete tabState[tabId];
  delete tabReputation[tabId];
});
