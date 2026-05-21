// popup.js — wires the popup UI to storage and the current tab's detection state.

const Core = globalThis.LookAlikeCore;
const KEY_BRANDS = "userBrands";
const KEY_ALLOW = "allowedDomains";

const els = {
  card: document.getElementById("status-card"),
  label: document.getElementById("status-label"),
  domain: document.getElementById("status-domain"),
  detail: document.getElementById("status-detail"),
  riskCard: document.getElementById("risk-card"),
  riskBand: document.getElementById("risk-band"),
  riskList: document.getElementById("risk-list"),
  siteActions: document.getElementById("site-actions"),
  trustBtn: document.getElementById("trust-btn"),
  untrustBtn: document.getElementById("untrust-btn"),
  brandName: document.getElementById("brand-name"),
  brandDomain: document.getElementById("brand-domain"),
  addBrand: document.getElementById("add-brand"),
  brandList: document.getElementById("brand-list"),
  brandCount: document.getElementById("brand-count"),
  trustedSection: document.getElementById("trusted-section"),
  trustedList: document.getElementById("trusted-list"),
  trustedCount: document.getElementById("trusted-count"),
  repCard: document.getElementById("reputation-card"),
  repBand: document.getElementById("rep-band"),
  repDisabled: document.getElementById("rep-disabled"),
  repEnabled: document.getElementById("rep-enabled"),
  vtKey: document.getElementById("vt-key"),
  saveKey: document.getElementById("save-key"),
  checkRep: document.getElementById("check-rep"),
  autoToggle: document.getElementById("auto-toggle"),
  repResult: document.getElementById("rep-result"),
  repFlag: document.getElementById("rep-flag"),
  repSource: document.getElementById("rep-source"),
  repBreakdown: document.getElementById("rep-breakdown"),
  repCached: document.getElementById("rep-cached"),
  repError: document.getElementById("rep-error"),
  repUsage: document.getElementById("rep-usage"),
  forgetKey: document.getElementById("forget-key")
};

let currentReg = null;
let lastLocalBand = "low";

function setStatus(cls, label, domain, detail) {
  els.card.className = "card " + cls;
  els.label.textContent = label;
  els.domain.textContent = domain || "";
  els.detail.textContent = detail || "";
}

function reasonText(finding) {
  const b = finding.matchedBrand.name;
  switch (finding.reason) {
    case "visual-spoof": return `Looks like “${b}” but isn't its real domain.`;
    case "typosquat": return `One or two characters off from “${b}.”`;
    case "brand-embedded": return `Contains “${b}” but isn't its real domain.`;
    case "brand-in-subdomain": return `Uses “${b}” in a subdomain of another owner.`;
    default: return `Resembles “${b}.”`;
  }
}

function renderRisk(risk) {
  if (!risk || !risk.signals) {
    els.riskCard.hidden = true;
    lastLocalBand = "low";
    return;
  }
  lastLocalBand = risk.band || "low";
  els.riskCard.hidden = false;
  const bandLabel = { low: "Low", elevated: "Elevated", high: "High" }[risk.band] || "—";
  els.riskBand.textContent = bandLabel;
  els.riskBand.className = "pill band-" + risk.band;
  els.riskList.innerHTML = "";
  risk.signals.forEach((s) => {
    const li = document.createElement("li");
    li.className = "signal-item" + (s.weight >= 4 ? " w-high" : "");
    const dot = document.createElement("span"); dot.className = "sig-dot";
    const text = document.createElement("div"); text.className = "sig-text";
    const lab = document.createElement("div"); lab.className = "sig-label"; lab.textContent = s.label;
    const det = document.createElement("div"); det.className = "sig-detail"; det.textContent = s.detail;
    text.appendChild(lab); text.appendChild(det);
    li.appendChild(dot); li.appendChild(text);
    els.riskList.appendChild(li);
  });
}

function renderState(state) {
  if (!state) {
    setStatus("status-clear", "No issues found", "", "This site doesn't resemble a watched brand.");
    els.siteActions.hidden = false;
    renderRisk(null);
    return;
  }
  currentReg = state.domain || null;
  renderRisk(state.risk);

  if (state.status === "allowlisted") {
    setStatus("status-allow", "Marked as trusted", state.domain, "You chose to trust this site. Warnings are off here.");
    els.siteActions.hidden = false;
    els.trustBtn.hidden = true;
    els.untrustBtn.hidden = false;
    return;
  }

  if (state.status === "warning") {
    let detail = "";
    if (state.domainFinding) detail = reasonText(state.domainFinding);
    else if (state.formFindings && state.formFindings.length) {
      const f = state.formFindings[0];
      detail = `A login form here submits to ${f.postsTo}.`;
    }
    setStatus("status-warning", "Warning", state.domain, detail);
    els.siteActions.hidden = false;
    return;
  }

  setStatus("status-clear", "No issues found", state.domain, "This site doesn't resemble a watched brand.");
  els.siteActions.hidden = false;
}

function loadCurrentTabState() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs[0];
    if (!tab || !tab.id) { renderState(null); return; }
    try {
      currentReg = tab.url ? Core.getRegistrableDomain(new URL(tab.url).hostname) : null;
    } catch (e) { currentReg = null; }

    chrome.runtime.sendMessage({ type: "LAG_GET_STATE", tabId: tab.id }, (resp) => {
      if (chrome.runtime.lastError) { renderState(null); refreshRepSection(); return; }
      renderState(resp && resp.state ? resp.state : { status: "clear", domain: currentReg });
      refreshRepSection();
    });
  });
}

// ---- Watched brands ----
function loadBrands() {
  chrome.storage.local.get([KEY_BRANDS], (d) => {
    const brands = d[KEY_BRANDS] || [];
    els.brandCount.textContent = String(brands.length);
    els.brandList.innerHTML = "";
    brands.forEach((b, i) => {
      const li = document.createElement("li");
      li.className = "brand-item";
      const text = document.createElement("div");
      text.className = "bi-text";
      const nm = document.createElement("div"); nm.className = "bi-name"; nm.textContent = b.name;
      const dm = document.createElement("div"); dm.className = "bi-domain"; dm.textContent = b.domain;
      text.appendChild(nm); text.appendChild(dm);
      const del = document.createElement("button");
      del.className = "bi-del"; del.textContent = "\u00d7"; del.title = "Remove";
      del.addEventListener("click", () => {
        brands.splice(i, 1);
        chrome.storage.local.set({ [KEY_BRANDS]: brands }, loadBrands);
      });
      li.appendChild(text); li.appendChild(del);
      els.brandList.appendChild(li);
    });
  });
}

function addBrand() {
  const name = els.brandName.value.trim();
  let domain = els.brandDomain.value.trim().toLowerCase();
  domain = domain.replace(/^https?:\/\//, "").replace(/^www\./, "").replace(/\/.*$/, "");
  if (!name || !domain || !domain.includes(".")) {
    els.brandDomain.focus();
    return;
  }
  chrome.storage.local.get([KEY_BRANDS], (d) => {
    const brands = d[KEY_BRANDS] || [];
    if (!brands.some((b) => b.domain === domain)) brands.push({ name, domain });
    chrome.storage.local.set({ [KEY_BRANDS]: brands }, () => {
      els.brandName.value = ""; els.brandDomain.value = "";
      loadBrands();
    });
  });
}

// ---- Trusted sites ----
function loadTrusted() {
  chrome.storage.local.get([KEY_ALLOW], (d) => {
    const allow = d[KEY_ALLOW] || {};
    const domains = Object.keys(allow);
    els.trustedCount.textContent = String(domains.length);
    els.trustedSection.hidden = domains.length === 0;
    els.trustedList.innerHTML = "";
    domains.forEach((dom) => {
      const li = document.createElement("li");
      li.className = "brand-item";
      const text = document.createElement("div");
      text.className = "bi-text";
      const nm = document.createElement("div"); nm.className = "bi-domain"; nm.textContent = dom;
      text.appendChild(nm);
      const del = document.createElement("button");
      del.className = "bi-del"; del.textContent = "\u00d7"; del.title = "Remove";
      del.addEventListener("click", () => {
        delete allow[dom];
        chrome.storage.local.set({ [KEY_ALLOW]: allow }, () => { loadTrusted(); loadCurrentTabState(); });
      });
      li.appendChild(text); li.appendChild(del);
      els.trustedList.appendChild(li);
    });
  });
}

els.addBrand.addEventListener("click", addBrand);
els.brandDomain.addEventListener("keydown", (e) => { if (e.key === "Enter") addBrand(); });

els.trustBtn.addEventListener("click", () => {
  if (!currentReg) return;
  chrome.storage.local.get([KEY_ALLOW], (d) => {
    const allow = d[KEY_ALLOW] || {};
    allow[currentReg] = Date.now();
    chrome.storage.local.set({ [KEY_ALLOW]: allow }, () => { loadTrusted(); loadCurrentTabState(); });
  });
});

els.untrustBtn.addEventListener("click", () => {
  if (!currentReg) return;
  chrome.storage.local.get([KEY_ALLOW], (d) => {
    const allow = d[KEY_ALLOW] || {};
    delete allow[currentReg];
    chrome.storage.local.set({ [KEY_ALLOW]: allow }, () => {
      els.trustBtn.hidden = false; els.untrustBtn.hidden = true;
      loadTrusted(); loadCurrentTabState();
    });
  });
});

els.autoToggle.addEventListener("change", async () => {
  await Reputation.setAutoCheck(els.autoToggle.checked);
  // If turned on while viewing a risky site, check it now.
  if (els.autoToggle.checked && currentReg && (lastLocalBand === "elevated" || lastLocalBand === "high")) {
    refreshRepSection();
  }
});

loadCurrentTabState();
loadBrands();
loadTrusted();

// ---- Reputation (opt-in, BYO key) ----
const VT_HOST = "https://www.virustotal.com/*";

async function refreshRepSection() {
  const enabled = await Reputation.isEnabled();
  els.repDisabled.hidden = enabled;
  els.repEnabled.hidden = !enabled;
  els.repBand.textContent = enabled ? "Ready" : "Off";
  els.repBand.className = "pill " + (enabled ? "band-unknown" : "");
  if (enabled) {
    const usage = await Reputation.getUsage();
    els.repUsage.textContent = `Checks today: ${usage.count}`;
    // Reflect the auto-check toggle state.
    const autoOn = await Reputation.isAutoCheckOn();
    if (els.autoToggle) els.autoToggle.checked = autoOn;

    // Show cached result for the current site, if any, without spending a call.
    // (The background worker owns automatic lookups now, to keep hover tooltips
    // fresh without requiring the popup to be open.)
    if (currentReg) {
      const cached = await Reputation.getCached(currentReg);
      if (cached) { renderRepResult(cached.result, true); }
    }
  }
}

const FLAG_LABELS = {
  low: "Low risk",
  medium: "Medium risk",
  high: "High risk",
  extreme: "Extremely high risk",
  unknown: "Unknown"
};

function renderRepResult(result, cached) {
  els.repResult.hidden = false;
  els.repError.hidden = true;
  const band = result.band || "unknown";
  els.repFlag.textContent = FLAG_LABELS[band] || "—";
  els.repFlag.className = "rep-flag flag-" + band;
  els.repSource.textContent = "via VirusTotal";
  els.repBand.textContent = FLAG_LABELS[band] || "—";
  els.repBand.className = "pill band-" + band;
  if (result.total === 0) {
    els.repBreakdown.textContent = "No security engine has data on this domain yet. Unknown is not the same as safe.";
  } else {
    els.repBreakdown.textContent =
      `${result.malicious} engine(s) flagged malicious, ${result.suspicious} suspicious, ` +
      `${result.harmless} harmless, out of ${result.total} with data.`;
  }
  els.repCached.textContent = cached ? "Showing a recently cached result." : "";
}

els.saveKey.addEventListener("click", async () => {
  const key = els.vtKey.value.trim();
  if (!key) { els.vtKey.focus(); return; }
  // Request the optional host permission only now, at opt-in time.
  let granted = true;
  try {
    granted = await chrome.permissions.request({ origins: [VT_HOST] });
  } catch (e) { granted = true; /* some contexts auto-grant */ }
  if (!granted) {
    els.repDisabled.hidden = false;
    return;
  }
  await Reputation.setApiKey(key);
  els.vtKey.value = "";
  refreshRepSection();
});

els.forgetKey.addEventListener("click", async () => {
  await Reputation.setApiKey("");
  try { await chrome.permissions.remove({ origins: [VT_HOST] }); } catch (e) {}
  els.repResult.hidden = true;
  refreshRepSection();
});

els.checkRep.addEventListener("click", async () => {
  if (!currentReg) return;
  els.checkRep.disabled = true;
  els.checkRep.textContent = "Checking…";
  els.repError.hidden = true;
  try {
    const { result, cached, usage, nearLimit } = await Reputation.checkReputation(currentReg, {});
    renderRepResult(result, cached);
    if (usage) els.repUsage.textContent = `Checks today: ${usage.count}`;
    if (nearLimit) {
      els.repError.hidden = false;
      els.repError.textContent = "You're near the free daily limit. Further checks may be rate-limited.";
    }
  } catch (err) {
    els.repError.hidden = false;
    els.repError.textContent = err.message || "Lookup failed.";
  } finally {
    els.checkRep.disabled = false;
    els.checkRep.textContent = "Check this site's reputation";
  }
});
