// content.js
// Runs on every page. Uses LookAlikeCore (loaded first via manifest order) to
// decide whether to warn the user, then injects a non-blocking banner.
// All logic is local; nothing leaves the browser.

(function () {
  "use strict";

  const Core = globalThis.LookAlikeCore;
  if (!Core) return;

  // The page-level warning banner and badge should only run in the TOP frame.
  // With all_frames enabled (for link-hover inside iframes), this guard stops
  // every embedded iframe from analyzing its own hostname and injecting banners.
  if (window.top !== window.self) return;

  const hostname = location.hostname;

  // Skip non-web and local contexts where the check is meaningless.
  if (!hostname || hostname === "localhost" || /^[\d.]+$/.test(hostname)) return;

  const STORAGE_KEY_DISMISSED = "dismissedDomains";
  const STORAGE_KEY_BRANDS = "userBrands";
  const STORAGE_KEY_ALLOW = "allowedDomains";

  chrome.storage.local.get(
    [STORAGE_KEY_DISMISSED, STORAGE_KEY_BRANDS, STORAGE_KEY_ALLOW],
    (data) => {
      const dismissed = data[STORAGE_KEY_DISMISSED] || {};
      const userBrands = data[STORAGE_KEY_BRANDS] || [];
      const allowed = data[STORAGE_KEY_ALLOW] || {};
      const reg = Core.getRegistrableDomain(hostname);

      // User has explicitly marked this domain as safe — respect that.
      if (allowed[reg]) {
        reportState({ status: "allowlisted", domain: reg });
        return;
      }

      const domainFinding = Core.analyzeHostname(hostname, userBrands);
      const formFindings = Core.analyzeLoginForms(document, hostname);
      const risk = Core.scanRiskSignals(document, location, userBrands);

      // Persist the latest state for the popup to read.
      reportState({
        status: domainFinding || formFindings.length || risk.band !== "low" ? "warning" : "clear",
        domain: reg,
        domainFinding,
        formFindings,
        risk
      });

      if (!domainFinding && formFindings.length === 0) return;

      // If the user dismissed this exact domain recently, stay quiet.
      const dismissedAt = dismissed[reg];
      if (dismissedAt && Date.now() - dismissedAt < 1000 * 60 * 60 * 24) return;

      injectBanner(domainFinding, formFindings, reg);
    }
  );

  function reportState(state) {
    try {
      chrome.runtime.sendMessage({ type: "LAG_STATE", state }, () => void chrome.runtime.lastError);
    } catch (e) {
      /* popup may be closed; ignore */
    }
  }

  function buildMessage(domainFinding, formFindings) {
    if (domainFinding) {
      const b = domainFinding.matchedBrand.name;
      const map = {
        "visual-spoof": `This address is built to look like “${b},” but it is not ${b}'s real website.`,
        "typosquat": `This address is one or two characters away from “${b}.” It may be a fake imitating ${b}.`,
        "brand-embedded": `This address contains “${b}” but is not ${b}'s real domain.`,
        "brand-in-subdomain": `“${b}” appears in this address, but the real owner of this site is a different domain.`
      };
      return {
        title: "This site may be impersonating a trusted brand",
        detail: map[domainFinding.reason] || `This address resembles “${b}.”`,
        sub: `You are on ${domainFinding.currentDomain}`
      };
    }
    const f = formFindings[0];
    return {
      title: "This login form sends your details to another site",
      detail: `A password field on ${f.pageDomain} submits to ${f.postsTo}.${f.insecure ? " The connection is also unencrypted (http)." : ""}`,
      sub: "Be careful entering your password here."
    };
  }

  function injectBanner(domainFinding, formFindings, reg) {
    if (document.getElementById("lag-banner-root")) return;

    const msg = buildMessage(domainFinding, formFindings);

    const host = document.createElement("div");
    host.id = "lag-banner-root";
    // Shadow DOM so the page's CSS cannot break our banner and vice versa.
    const shadow = host.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = BANNER_CSS;
    shadow.appendChild(style);

    const wrap = document.createElement("div");
    wrap.className = "lag-wrap";
    wrap.setAttribute("role", "alert");
    wrap.innerHTML = `
      <div class="lag-stripe"></div>
      <div class="lag-body">
        <div class="lag-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
            <line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line>
          </svg>
        </div>
        <div class="lag-text">
          <p class="lag-title"></p>
          <p class="lag-detail"></p>
          <p class="lag-sub"></p>
        </div>
        <div class="lag-actions">
          <button class="lag-btn lag-leave" type="button">Take me back to safety</button>
          <button class="lag-btn lag-trust" type="button">I trust this site</button>
          <button class="lag-close" type="button" aria-label="Dismiss">&times;</button>
        </div>
      </div>
    `;
    shadow.appendChild(wrap);

    wrap.querySelector(".lag-title").textContent = msg.title;
    wrap.querySelector(".lag-detail").textContent = msg.detail;
    wrap.querySelector(".lag-sub").textContent = msg.sub;

    (document.documentElement || document.body).appendChild(host);

    wrap.querySelector(".lag-leave").addEventListener("click", () => {
      // Navigate back if there's history; otherwise close the banner.
      if (history.length > 1) history.back();
      else host.remove();
    });

    wrap.querySelector(".lag-trust").addEventListener("click", () => {
      chrome.storage.local.get([STORAGE_KEY_ALLOW], (d) => {
        const allow = d[STORAGE_KEY_ALLOW] || {};
        allow[reg] = Date.now();
        chrome.storage.local.set({ [STORAGE_KEY_ALLOW]: allow }, () => host.remove());
      });
    });

    wrap.querySelector(".lag-close").addEventListener("click", () => {
      chrome.storage.local.get([STORAGE_KEY_DISMISSED], (d) => {
        const dis = d[STORAGE_KEY_DISMISSED] || {};
        dis[reg] = Date.now();
        chrome.storage.local.set({ [STORAGE_KEY_DISMISSED]: dis }, () => host.remove());
      });
    });
  }

  const BANNER_CSS = `
    :host { all: initial; }
    .lag-wrap {
      position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;
      font-family: ui-sans-serif, -apple-system, "Segoe UI", Roboto, sans-serif;
      background: #1a1410; color: #fdf6ee;
      box-shadow: 0 8px 30px rgba(0,0,0,.45);
      animation: lag-drop .32s cubic-bezier(.22,1,.36,1);
    }
    @keyframes lag-drop { from { transform: translateY(-100%); } to { transform: translateY(0); } }
    .lag-stripe {
      height: 4px;
      background: repeating-linear-gradient(45deg,#e8a13a 0 12px,#1a1410 12px 24px);
    }
    .lag-body {
      display: flex; align-items: flex-start; gap: 14px;
      max-width: 1100px; margin: 0 auto; padding: 14px 20px;
    }
    .lag-icon { color: #f2b04a; flex: 0 0 auto; margin-top: 2px; }
    .lag-text { flex: 1 1 auto; min-width: 0; }
    .lag-title { margin: 0 0 2px; font-size: 15px; font-weight: 700; letter-spacing: .01em; }
    .lag-detail { margin: 0 0 2px; font-size: 13.5px; line-height: 1.45; color: #efe3d4; }
    .lag-sub { margin: 0; font-size: 12px; color: #c8a98a; font-variant-numeric: tabular-nums; }
    .lag-actions { display: flex; align-items: center; gap: 8px; flex: 0 0 auto; }
    .lag-btn {
      border: 0; border-radius: 8px; padding: 8px 14px; font-size: 13px; font-weight: 600;
      cursor: pointer; white-space: nowrap; transition: transform .08s ease, filter .15s ease;
    }
    .lag-btn:active { transform: translateY(1px); }
    .lag-leave { background: #f2b04a; color: #2a1d0c; }
    .lag-leave:hover { filter: brightness(1.06); }
    .lag-trust { background: transparent; color: #d9c3a8; border: 1px solid #5a4733; }
    .lag-trust:hover { background: rgba(255,255,255,.05); }
    .lag-close {
      background: transparent; border: 0; color: #b89a78; font-size: 22px;
      line-height: 1; cursor: pointer; padding: 2px 6px; border-radius: 6px;
    }
    .lag-close:hover { color: #fff; }
    @media (max-width: 680px) {
      .lag-body { flex-wrap: wrap; }
      .lag-actions { width: 100%; justify-content: flex-end; }
    }
  `;
})();
