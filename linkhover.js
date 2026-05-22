// linkhover.js
// Shows a small, styled tooltip when the user hovers a link, giving an instant
// LOCAL read of the link's destination (lookalike / punycode / http / cross-site).
// A "Check security" button performs an explicit, on-demand VirusTotal lookup
// for that one link — so the API quota is only ever spent on user intent.

(function () {
  "use strict";

  const Core = globalThis.LookAlikeCore;
  if (!Core) return;

  // With all_frames enabled, this also runs inside iframes (e.g. ad frames,
  // where malicious links hide). That's intentional. But skip frames that are
  // too small to show a tooltip in, or zero-size/hidden frames, to avoid wasted
  // listeners in the many tiny tracking iframes on a typical page.
  const inFrame = window.top !== window.self;
  if (inFrame) {
    const w = window.innerWidth || 0;
    const h = window.innerHeight || 0;
    if (w < 120 || h < 60) return; // too small to be a real, hoverable ad/content frame
  }

  const HOVER_DELAY_MS = 350; // don't fire on quick mouse passes
  const HIDE_DELAY_MS = 200;

  let hostEl = null;
  let shadow = null;
  let showTimer = null;
  let hideTimer = null;
  let currentDomain = null; // registrable domain currently shown
  let pinned = false; // true once the user interacts (so it doesn't auto-hide)
  let userBrands = [];

  // Load user-added brands once, and keep them current.
  try {
    chrome.storage.local.get(["userBrands"], (d) => { userBrands = d.userBrands || []; });
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && changes.userBrands) userBrands = changes.userBrands.newValue || [];
    });
  } catch (e) { /* storage unavailable; fall back to built-in brands */ }

  function ensureTooltip() {
    if (hostEl) return;
    hostEl = document.createElement("div");
    hostEl.id = "lag-hover-root";
    shadow = hostEl.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = CSS;
    shadow.appendChild(style);
    const card = document.createElement("div");
    card.className = "card";
    card.id = "card";
    shadow.appendChild(card);
    (document.documentElement || document.body).appendChild(hostEl);

    // Keep open while the pointer is over the tooltip itself.
    card.addEventListener("mouseenter", () => { clearTimeout(hideTimer); });
    card.addEventListener("mouseleave", () => {
      // Once the pointer leaves the tooltip, it should always close — even if a
      // check was run (which set pinned). Clear the pin so the hide proceeds.
      pinned = false;
      forceHide();
    });
  }

  function position(x, y) {
    const card = shadow.getElementById("card");
    const pad = 14;
    // Measure after content set.
    const rect = card.getBoundingClientRect();
    let left = x + pad;
    let top = y + pad;
    if (left + rect.width > window.innerWidth - 8) left = x - rect.width - pad;
    if (top + rect.height > window.innerHeight - 8) top = y - rect.height - pad;
    card.style.left = Math.max(8, left) + "px";
    card.style.top = Math.max(8, top) + "px";
  }

  // High-risk TLDs disproportionately abused for phishing/malware.
  const RISKY_TLDS = ["zip", "mov", "tk", "top", "gq", "ml", "cf", "ga", "xyz", "country", "kim", "work", "click"];
  // Known URL redirector / shortener patterns where the real target may be in a param.
  const REDIRECTORS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly", "is.gd", "rebrand.ly"];
  const TRACKING_PARAMS = /^(utm_|fbclid$|gclid$|mc_eid$|mc_cid$|ref$|ref_src$|igshid$|_hsenc$|_hsmi$|yclid$|msclkid$)/i;
  // Real TLDs we accept when deciding whether link *text* is a genuine domain
  // (so social handles like "name.bengaluru" aren't mistaken for domains).
  const COMMON_TLDS = ["com", "org", "net", "io", "co", "gov", "edu", "info", "biz",
    "us", "uk", "ca", "au", "de", "fr", "in", "jp", "cn", "ru", "br", "es", "it",
    "nl", "se", "no", "ch", "app", "dev", "ai", "me", "tv", "xyz", "online", "site",
    "shop", "store", "tech", "live", "news", "blog", "club", "gg", "to"];

  function cleanUrl(u) {
    try {
      const copy = new URL(u.href);
      const toDelete = [];
      copy.searchParams.forEach((_, k) => { if (TRACKING_PARAMS.test(k)) toDelete.push(k); });
      toDelete.forEach((k) => copy.searchParams.delete(k));
      let s = copy.host + copy.pathname;
      if (copy.search) s += copy.search;
      return { display: s.replace(/\/$/, ""), removed: toDelete.length };
    } catch (e) {
      return { display: u.host + u.pathname, removed: 0 };
    }
  }

  // Tries to recover the real target from a known redirector's query string.
  function unwrapRedirect(u) {
    const host = u.hostname.replace(/^www\./, "");
    const isGoogleUrl = host === "google.com" && u.pathname === "/url";
    if (REDIRECTORS.includes(host) || isGoogleUrl) {
      for (const key of ["url", "q", "u", "target", "dest", "redirect"]) {
        const v = u.searchParams.get(key);
        if (v && /^https?:/i.test(v)) {
          try { return new URL(v); } catch (e) { /* ignore */ }
        }
      }
      return { shortener: true };
    }
    return null;
  }

  function describeLinkType(u, anchor) {
    if (u.protocol === "mailto:") return "Opens an email";
    if (anchor && anchor.hasAttribute("download")) return "Downloads a file";
    if (anchor && anchor.target === "_blank") return "Opens in a new tab";
    return null;
  }

  function localReadFor(url, anchor) {
    let u;
    try { u = new URL(url, location.href); } catch (e) { return null; }
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;

    // Resolve redirectors to the real destination where possible.
    let effective = u;
    let viaRedirect = null;
    const unwrapped = unwrapRedirect(u);
    if (unwrapped && unwrapped.href) { effective = unwrapped; viaRedirect = "resolved"; }
    else if (unwrapped && unwrapped.shortener) { viaRedirect = "shortener"; }

    const hostname = effective.hostname;
    const reg = Core.getRegistrableDomain(hostname);
    const finding = Core.analyzeHostname(hostname, userBrands);

    const signals = [];   // real warnings (drive the band)
    const notes = [];     // informational, never escalate the band

    if (finding) {
      const why = {
        "visual-spoof": `Looks like “${finding.matchedBrand.name}” using look-alike characters`,
        "typosquat": `One or two letters off from “${finding.matchedBrand.name}”`,
        "brand-embedded": `Contains “${finding.matchedBrand.name}” but isn't its real domain`,
        "brand-in-subdomain": `Uses “${finding.matchedBrand.name}” as a subdomain of another owner`
      }[finding.reason] || `Resembles “${finding.matchedBrand.name}”`;
      signals.push({ level: finding.confidence === "high" ? "high" : "med", text: why });
    }

    // Link text vs destination mismatch — a top phishing tell, BUT it must be
    // careful: a social handle like "royalchallengers.bengaluru" or a path is
    // not a spoofed domain. We only flag when the visible text genuinely looks
    // like a standalone domain with a real TLD, AND that text isn't simply the
    // path/handle on the destination site.
    let textMismatch = false;
    if (anchor) {
      const label = (anchor.textContent || "").trim().toLowerCase();
      // Require the text to look like JUST a domain (optionally with scheme/www),
      // not a sentence or handle embedded in other words.
      const domainOnly = label.replace(/^https?:\/\//, "").replace(/^www\./, "").replace(/\/.*$/, "");
      const looksLikeBareDomain = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domainOnly);
      const textTld = domainOnly.split(".").pop();
      const realTld = COMMON_TLDS.includes(textTld);
      if (looksLikeBareDomain && realTld) {
        const textReg = Core.getRegistrableDomain(domainOnly);
        // Guard: if the text appears in the destination's path, it's a handle/
        // page on that site (e.g. instagram.com/royalchallengers.bengaluru),
        // not an impersonation. Also skip if registrable domains actually match.
        const inPath = effective.pathname.toLowerCase().includes(domainOnly);
        if (textReg && reg && textReg !== reg && !inPath) {
          textMismatch = true;
          signals.push({ level: "high", text: `Link says “${textReg}” but goes to ${reg}` });
        }
      }
    }

    if (/(^|\.)xn--/.test(hostname)) signals.push({ level: "med", text: "Uses encoded characters that can mimic letters" });
    if (effective.protocol === "http:") signals.push({ level: "med", text: "Connection is not encrypted (http)" });
    if (/^[\d.]+$/.test(hostname)) signals.push({ level: "med", text: "Goes to a raw IP address, not a domain name" });

    const tld = reg ? reg.split(".").pop() : "";
    if (RISKY_TLDS.includes(tld)) signals.push({ level: "low", text: `“.${tld}” is a domain ending often used for scams` });

    if ((hostname.match(/-/g) || []).length >= 3) signals.push({ level: "low", text: "Unusually many hyphens in the address" });
    if (hostname.split(".").length >= 5) signals.push({ level: "low", text: "Unusually long subdomain chain" });

    // Informational notes (do not raise the band).
    if (viaRedirect === "shortener") notes.push("Shortened link — true destination is hidden");
    else if (viaRedirect === "resolved") notes.push(`Redirects to ${reg}`);
    const pageReg = Core.getRegistrableDomain(location.hostname);
    if (reg && pageReg && reg !== pageReg) notes.push(`External site`);
    const linkType = describeLinkType(u, anchor);
    if (linkType) notes.push(linkType);

    const cleaned = cleanUrl(effective);
    if (cleaned.removed > 0) notes.push(`${cleaned.removed} tracking parameter${cleaned.removed > 1 ? "s" : ""} removed`);

    let band = "clean";
    if (signals.some((s) => s.level === "high")) band = "high";
    else if (signals.some((s) => s.level === "med")) band = "med";
    else if (signals.some((s) => s.level === "low")) band = "info";

    return { reg, hostname, band, signals, notes, cleanDisplay: cleaned.display, url: effective.href,
             redirected: viaRedirect === "resolved" || viaRedirect === "shortener", textMismatch };
  }

  function directnessIcon(read) {
    // Shows whether the link goes straight to its destination or bounces/misleads.
    // "direct" = goes where it says; "redirect" = shortener/redirector or the
    // visible text disagrees with the real target.
    const redirects = read.redirected || read.textMismatch;
    if (redirects) {
      // arrow-with-bend (redirect) icon
      return `<span class="dir dir-redirect" title="This link redirects or points elsewhere">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4v6h6"/><path d="M20 20a8 8 0 0 0-8-8H4"/></svg>
      </span>`;
    }
    return `<span class="dir dir-direct" title="This link goes straight to its destination">
      <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="M13 6l6 6-6 6"/></svg>
    </span>`;
  }

  function render(read, repState) {
    const card = shadow.getElementById("card");
    const bandClass = "band-" + read.band;

    // Warning signals (only shown when present).
    const sigHtml = read.signals.length
      ? `<ul class="sigs">${read.signals.map((s) => `<li class="lvl-${s.level}">${escapeHtml(s.text)}</li>`).join("")}</ul>`
      : "";

    // Directness line: does the link go where it says, or redirect/mislead?
    const directText = (read.redirected || read.textMismatch)
      ? "Redirects or points to a different destination"
      : "Goes directly to this site";
    const directClass = (read.redirected || read.textMismatch) ? "direct-warn" : "direct-ok";
    const directHtml = `<p class="direct ${directClass}">${directText}</p>`;

    // Informational notes (external site, tracking stripped, etc.).
    const notesHtml = read.notes && read.notes.length
      ? `<div class="notes">${read.notes.map((n) => `<span class="note">${escapeHtml(n)}</span>`).join("")}</div>`
      : "";

    // The actual destination, de-cluttered.
    const urlHtml = read.cleanDisplay
      ? `<div class="cleanurl">${escapeHtml(read.cleanDisplay)}</div>`
      : "";

    let repHtml;
    if (repState && repState.status === "loading") {
      repHtml = `<div class="rep"><span class="spinner"></span> Checking reputation…</div>`;
    } else if (repState && repState.status === "done") {
      const word = { low: "Low risk", medium: "Medium risk", high: "High risk", extreme: "Extremely high risk", unknown: "Unknown" }[repState.band] || repState.band;
      repHtml = `<div class="rep rep-${repState.band}">Reputation: <strong>${word}</strong>${repState.detail ? `<span class="rep-detail">${escapeHtml(repState.detail)}</span>` : ""}</div>`;
    } else if (repState && repState.status === "error") {
      repHtml = `<div class="rep rep-err">${escapeHtml(repState.message || "Lookup failed")}</div>`;
    } else if (repState && repState.status === "unavailable") {
      repHtml = `<div class="rep-hint">Add a VirusTotal key in the extension popup to enable reputation checks.</div>`;
    } else {
      repHtml = `<button class="check" id="check-btn" type="button">Check security of this link</button>`;
    }

    card.className = "card " + bandClass;
    card.innerHTML = `
      <div class="head">
        ${directnessIcon(read)}
        <span class="dom">${escapeHtml(read.reg || read.hostname)}</span>
      </div>
      ${urlHtml}
      ${directHtml}
      ${sigHtml}
      ${notesHtml}
      ${repHtml}
    `;

    const btn = shadow.getElementById("check-btn");
    if (btn) {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        pinned = true; // keep the tooltip open during the lookup
        requestReputation(read);
      });
    }
  }

  // True only while the extension context is still alive. After an extension
  // reload/update, content scripts in already-open tabs lose their context;
  // calling chrome.runtime.* then throws "Extension context invalidated".
  function contextAlive() {
    try { return !!(chrome.runtime && chrome.runtime.id); }
    catch (e) { return false; }
  }

  // On-demand reputation lookup for a hovered link (only on button click, so the
  // API quota is never spent automatically).
  function requestReputation(read) {
    if (!contextAlive()) {
      render(read, { status: "error", message: "Reload this page to enable checks." });
      return;
    }
    render(read, { status: "loading" });
    try {
      chrome.runtime.sendMessage(
        { type: "LAG_CHECK_LINK", domain: read.reg },
        (resp) => {
          if (chrome.runtime.lastError || !resp) {
            render(read, { status: "error", message: "Could not reach the extension." });
            return;
          }
          if (resp.status === "unavailable") { render(read, { status: "unavailable" }); return; }
          if (resp.status === "error") { render(read, { status: "error", message: resp.message }); return; }
          const r = resp.result;
          let detail = "";
          if (r) {
            if (r.total === 0) {
              detail = "No engine has data on this domain yet.";
            } else {
              const mal = r.malicious || 0;
              const sus = r.suspicious || 0;
              const flagged = mal + sus;
              if (flagged === 0) {
                detail = `No engines flagged it (of ${r.total})`;
              } else if (sus > 0 && mal > 0) {
                detail = `${mal} flagged, ${sus} suspicious of ${r.total} engines`;
              } else if (sus > 0) {
                detail = `${sus} flagged it as suspicious of ${r.total} engines`;
              } else {
                detail = `${mal} flagged of ${r.total} engines`;
              }
            }
          }
          render(read, { status: "done", band: r ? r.band : "unknown", detail });
        }
      );
    } catch (e) {
      render(read, { status: "error", message: "Reload this page to enable checks." });
    }
  }

  function show(read, x, y) {
    ensureTooltip();
    pinned = false;
    currentDomain = read.reg;
    render(read, null);
    const card = shadow.getElementById("card");
    card.style.display = "block";
    position(x, y);
  }

  function forceHide() {
    clearTimeout(hideTimer);
    if (hostEl && shadow) {
      const card = shadow.getElementById("card");
      if (card) card.style.display = "none";
    }
    currentDomain = null;
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  // --- event wiring ---
  document.addEventListener("mouseover", (e) => {
    const a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a) return;
    const href = a.getAttribute("href");
    if (!href || href.startsWith("#") || href.startsWith("javascript:")) return;
    clearTimeout(showTimer);
    clearTimeout(hideTimer);
    const x = e.clientX, y = e.clientY;
    showTimer = setTimeout(() => {
      const read = localReadFor(a.href, a);
      if (!read) return;
      if (read.reg === currentDomain) return; // already showing this one
      show(read, x, y);
    }, HOVER_DELAY_MS);
  });

  document.addEventListener("mouseout", (e) => {
    const a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a) return;
    clearTimeout(showTimer);
    // Don't schedule a slow hide here; the mousemove handler below decides
    // instantly based on where the cursor actually is.
  });

  // Primary dismiss logic: the tooltip is visible only while the cursor is over
  // the link or over the tooltip itself. The moment it's over neither, hide
  // immediately. The brief timer (just long enough to survive the 1px gap when
  // moving from link to tooltip) preserves the link->tooltip bridge for the
  // "Check security" button without any noticeable lingering.
  document.addEventListener("mousemove", (e) => {
    if (!hostEl || !shadow) return;
    const card = shadow.getElementById("card");
    if (!card || card.style.display === "none") return;
    const overLink = !!(e.target && e.target.closest && e.target.closest("a[href]"));
    const overTooltip = e.target === hostEl; // shadow host
    if (overLink || overTooltip) {
      clearTimeout(hideTimer);
    } else {
      scheduleHideFast();
    }
  });

  // Near-instant hide. The tiny delay only exists to bridge the 1-2px gap
  // between a link and the tooltip; anywhere else it feels immediate.
  function scheduleHideFast() {
    clearTimeout(hideTimer);
    hideTimer = setTimeout(() => {
      pinned = false;
      forceHide();
    }, 60);
  }

  const CSS = `
    :host { all: initial; }
    .card {
      position: fixed; z-index: 2147483647; display: none;
      max-width: 270px; min-width: 190px;
      font-family: ui-sans-serif, -apple-system, "Segoe UI", Roboto, sans-serif;
      color: #f4f4f5;
      /* translucent black frosted glass */
      background: rgba(8, 8, 10, 0.66);
      -webkit-backdrop-filter: blur(20px) saturate(150%);
      backdrop-filter: blur(20px) saturate(150%);
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-left: 3px solid rgba(127,176,105,.9);
      border-radius: 11px; padding: 10px 11px;
      box-shadow: 0 10px 32px rgba(0,0,0,.42), inset 0 1px 0 rgba(255,255,255,.06);
      font-size: 12px; line-height: 1.4;
      transform-origin: top left;
      animation: lag-pop .16s cubic-bezier(.22,1,.36,1);
    }
    @keyframes lag-pop {
      from { opacity: 0; transform: translateY(-6px) scale(.97); }
      to   { opacity: 1; transform: translateY(0) scale(1); }
    }
    /* band-colored left accent */
    .band-clean { border-left-color: rgba(127,176,105,.9); }
    .band-info  { border-left-color: rgba(242,176,74,.9); }
    .band-med   { border-left-color: rgba(232,128,79,.95); }
    .band-high  { border-left-color: rgba(224,101,79,1); }

    .head { display: flex; align-items: center; gap: 8px; margin-bottom: 3px; }
    .dir { flex: 0 0 auto; display: grid; place-items: center; width: 20px; height: 20px; border-radius: 6px; }
    .dir-direct { color: #9fcaa0; background: rgba(127,176,105,.16); }
    .dir-redirect { color: #f0a070; background: rgba(232,128,79,.18); }
    .dom { font-size: 12.5px; font-weight: 700; color: #fff; word-break: break-all; flex: 1 1 auto; min-width: 0; }

    .cleanurl {
      font-size: 10.5px; color: #b9a78d; word-break: break-all; margin: 0 0 6px;
      font-variant-numeric: tabular-nums; opacity: .8;
    }
    .direct { margin: 0 0 2px; font-size: 12px; font-weight: 600; }
    .direct-ok { color: #9fcaa0; }
    .direct-warn { color: #f0a070; }

    .sigs { list-style: none; margin: 6px 0 0; padding: 0; display: flex; flex-direction: column; gap: 5px; }
    .sigs li { position: relative; padding-left: 15px; font-size: 11.5px; color: #f4ebdd; }
    .sigs li::before { content: ""; position: absolute; left: 0; top: 6px; width: 6px; height: 6px; border-radius: 50%; }
    .lvl-high::before { background: #e0654f; box-shadow: 0 0 6px rgba(224,101,79,.7); }
    .lvl-med::before { background: #f0a070; }
    .lvl-low::before { background: #f2b04a; }

    .notes { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 8px; }
    .note {
      font-size: 10px; color: #cbb89c; padding: 2px 7px; border-radius: 999px;
      background: rgba(255,255,255,.06); border: 1px solid rgba(255,255,255,.08);
    }

    .rep { margin-top: 10px; font-size: 12px; padding: 7px 9px; border-radius: 8px; background: rgba(255,255,255,.05); border: 1px solid rgba(255,255,255,.08); }
    .rep strong { font-weight: 700; }
    .check {
      margin-top: 11px; width: 100%; border: 1px solid rgba(242,176,74,.4);
      background: rgba(242,176,74,.12); color: #f2b04a; border-radius: 9px;
      padding: 8px; font-size: 12px; font-weight: 700; cursor: pointer; font-family: inherit;
      transition: background .15s ease;
    }
    .check:hover { background: rgba(242,176,74,.22); }
    .rep-hint { margin-top: 10px; font-size: 11px; color: #b9a78d; }
    .rep-detail { display: block; font-size: 10.5px; color: #b9a78d; margin-top: 2px; }
    .rep-low strong { color: #9fcaa0; }
    .rep-medium strong { color: #f2b04a; }
    .rep-high strong { color: #f0a070; }
    .rep-extreme strong { color: #e0654f; }
    .rep-unknown strong { color: #c9b69c; }
    .rep-err { color: #e0654f; }
    .spinner {
      display: inline-block; width: 10px; height: 10px; border: 2px solid rgba(255,255,255,.2);
      border-top-color: #f2b04a; border-radius: 50%; animation: spin .7s linear infinite; vertical-align: -1px;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
  `;
})();
