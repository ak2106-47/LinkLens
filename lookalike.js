// lookalike.js
// Core detection logic for LinkLens.
// Pure functions, no DOM/Chrome dependencies, so this file is easy to unit-test.
// Exposed on globalThis so the content script (content.js) can call it.

(function () {
  "use strict";

  // A small, curated list of high-value brands that are common phishing targets.
  // Kept intentionally short: false positives are worse than misses for trust.
  const PROTECTED_BRANDS = [
    { name: "PayPal", domain: "paypal.com" },
    { name: "Google", domain: "google.com" },
    { name: "Apple", domain: "apple.com" },
    { name: "Microsoft", domain: "microsoft.com" },
    { name: "Amazon", domain: "amazon.com" },
    { name: "Facebook", domain: "facebook.com" },
    { name: "Instagram", domain: "instagram.com" },
    { name: "Netflix", domain: "netflix.com" },
    { name: "Bank of America", domain: "bankofamerica.com" },
    { name: "Wells Fargo", domain: "wellsfargo.com" },
    { name: "Chase", domain: "chase.com" },
    { name: "Coinbase", domain: "coinbase.com" },
    { name: "Binance", domain: "binance.com" },
    { name: "DocuSign", domain: "docusign.com" },
    { name: "LinkedIn", domain: "linkedin.com" },
    { name: "Dropbox", domain: "dropbox.com" },
    { name: "Steam", domain: "steampowered.com" },
    { name: "Outlook", domain: "outlook.com" },
    { name: "WhatsApp", domain: "whatsapp.com" },
    // Payments & fintech
    { name: "Stripe", domain: "stripe.com" },
    { name: "Venmo", domain: "venmo.com" },
    { name: "Cash App", domain: "cash.app" },
    { name: "Zelle", domain: "zellepay.com" },
    { name: "Wise", domain: "wise.com" },
    { name: "Revolut", domain: "revolut.com" },
    // Banks
    { name: "Citibank", domain: "citi.com" },
    { name: "Capital One", domain: "capitalone.com" },
    { name: "American Express", domain: "americanexpress.com" },
    { name: "HSBC", domain: "hsbc.com" },
    { name: "Barclays", domain: "barclays.co.uk" },
    // Crypto
    { name: "Kraken", domain: "kraken.com" },
    { name: "MetaMask", domain: "metamask.io" },
    { name: "Ledger", domain: "ledger.com" },
    { name: "Crypto.com", domain: "crypto.com" },
    // Email & cloud
    { name: "Gmail", domain: "gmail.com" },
    { name: "Yahoo", domain: "yahoo.com" },
    { name: "ProtonMail", domain: "proton.me" },
    { name: "iCloud", domain: "icloud.com" },
    // Retail & misc high-value
    { name: "eBay", domain: "ebay.com" },
    { name: "Walmart", domain: "walmart.com" },
    { name: "Target", domain: "target.com" },
    { name: "Spotify", domain: "spotify.com" },
    { name: "Twitch", domain: "twitch.tv" },
    { name: "X", domain: "x.com" },
    { name: "Reddit", domain: "reddit.com" },
    { name: "GitHub", domain: "github.com" },
    { name: "Adobe", domain: "adobe.com" }
  ];

  // Characters that look alike — used to normalize a domain so visual spoofs
  // (paypaI.com with capital i, rn->m, 0->o) collapse onto the real string.
  const CONFUSABLES = {
    "0": "o",
    "1": "l",
    "|": "l",
    "!": "i",
    "5": "s",
    "$": "s",
    "@": "a",
    "vv": "w",
    "rn": "m",
    "cl": "d"
  };

  // Homoglyph map: common non-Latin Unicode chars that imitate Latin letters
  // (Cyrillic а, е, о, etc.). These power IDN / "punycode" homograph attacks.
  const HOMOGLYPHS = {
    "\u0430": "a", // Cyrillic а
    "\u0435": "e", // Cyrillic е
    "\u043e": "o", // Cyrillic о
    "\u0440": "p", // Cyrillic р
    "\u0441": "c", // Cyrillic с
    "\u0445": "x", // Cyrillic х
    "\u0443": "y", // Cyrillic у
    "\u0456": "i", // Cyrillic і
    "\u0501": "d",
    "\u03bf": "o", // Greek omicron
    "\u0261": "g"
  };

  function getRegistrableDomain(hostname) {
    // Lightweight eTLD+1 extraction. Not a full Public Suffix List, but handles
    // the common cases. Strips a leading "www.".
    if (!hostname) return "";
    let h = hostname.toLowerCase().replace(/^www\./, "");
    const parts = h.split(".");
    if (parts.length <= 2) return h;
    // Handle common two-level TLDs (co.uk, com.au, co.in, etc.)
    const twoLevel = ["co", "com", "org", "net", "gov", "edu", "ac"];
    const last = parts[parts.length - 1];
    const secondLast = parts[parts.length - 2];
    if (twoLevel.includes(secondLast) && last.length === 2) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  function stripTld(registrableDomain) {
    const parts = registrableDomain.split(".");
    return parts.length > 1 ? parts.slice(0, -1).join(".") : registrableDomain;
  }

  function normalize(label) {
    let s = label.toLowerCase();
    // Replace homoglyphs first (single chars).
    s = s.replace(/./g, (ch) => HOMOGLYPHS[ch] || ch);
    // Replace multi-char confusables, then single-char ones.
    for (const [from, to] of Object.entries(CONFUSABLES)) {
      if (from.length > 1) s = s.split(from).join(to);
    }
    s = s.replace(/./g, (ch) => CONFUSABLES[ch] || ch);
    // Drop separators that attackers insert (pay-pal, pay_pal).
    s = s.replace(/[-_.]/g, "");
    return s;
  }

  // Classic Levenshtein edit distance.
  function editDistance(a, b) {
    const m = a.length;
    const n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(
          dp[i - 1][j] + 1,
          dp[i][j - 1] + 1,
          dp[i - 1][j - 1] + cost
        );
      }
    }
    return dp[m][n];
  }

  // Domains that legitimately belong to protected brands (alternate/official
  // domains, infrastructure, CDNs). These must NEVER be flagged as impersonating
  // — e.g. cloud.microsoft is real Microsoft infrastructure that hosts Outlook.
  const LEGIT_DOMAINS = new Set([
    "cloud.microsoft", "microsoftonline.com", "live.com", "office.com", "office365.com",
    "msn.com", "bing.com", "azure.com", "sharepoint.com", "onedrive.com", "skype.com",
    "google.com", "googleusercontent.com", "gstatic.com", "googleapis.com", "withgoogle.com",
    "youtube.com", "youtu.be", "blogger.com", "googlemail.com",
    "apple.com", "icloud.com", "me.com", "mzstatic.com",
    "amazon.com", "amazonaws.com", "a2z.com", "primevideo.com",
    "facebook.com", "fb.com", "fbcdn.net", "messenger.com", "instagram.com", "whatsapp.com",
    "paypal.com", "paypalobjects.com",
    "fbsbx.com", "cdninstagram.com"
  ]);

  // True if `token` appears in `text` as a meaningful segment match — either a
  // whole separator-bounded segment, or at the start/end of a segment (so
  // "citibank" matches brand "citi", and "paypal-x" matches "paypal"), but NOT
  // buried in the middle of a word ("thepiratebay" does NOT match "ebay",
  // "royalchallengers" does NOT match a brand sitting mid-string).
  function containsToken(text, token) {
    if (!text || !token || token.length < 4) return false;
    const segments = text.split(/[-_.]/);
    for (const seg of segments) {
      if (seg === token) return true;
      // Brand at the START of a segment: real brand-embedding phishing leads
      // with the brand to look legitimate ("citibank", "paypal-login",
      // "apple-verify"). We deliberately do NOT match a brand that merely ends a
      // segment, because that catches coincidences ("piratebay" ends "ebay").
      if (seg.startsWith(token)) return true;
    }
    return false;
  }

  // Returns a finding object or null. A finding means: the current hostname
  // looks like a protected brand but is NOT actually that brand's domain.
  function analyzeHostname(hostname, extraBrands) {
    const brands = PROTECTED_BRANDS.concat(extraBrands || []);
    const reg = getRegistrableDomain(hostname);
    if (!reg) return null;

    // Never flag a known-legitimate brand-owned domain.
    if (LEGIT_DOMAINS.has(reg)) return null;

    const regLabel = stripTld(reg);
    const normCurrent = normalize(regLabel);

    // The subdomain portion (everything before the registrable domain), used to
    // catch brand-in-subdomain phishing like "paypal.secure-login.com".
    const hostClean = (hostname || "").toLowerCase().replace(/^www\./, "");
    const subPart = hostClean.endsWith(reg)
      ? hostClean.slice(0, hostClean.length - reg.length).replace(/\.$/, "")
      : "";
    const normSub = normalize(subPart);

    for (const brand of brands) {
      const brandReg = getRegistrableDomain(brand.domain);

      // Exact match on the registrable domain => this IS the real site. Safe.
      if (reg === brandReg) return null;

      {
        const brandRegLabelEarly = stripTld(brandReg);
        const normBrandEarly = normalize(brandRegLabelEarly);
        // Brand name appears as a distinct token in the subdomain of a
        // different registrable domain (not coincidental in-word letters).
        if (
          normBrandEarly.length >= 4 &&
          normSub &&
          (normSub === normBrandEarly || containsToken(subPart, brandRegLabelEarly))
        ) {
          return {
            matchedBrand: brand,
            currentDomain: reg,
            reason: "brand-in-subdomain",
            confidence: "medium"
          };
        }
      }

      const brandLabel = stripTld(brandReg);
      const normBrand = normalize(brandLabel);

      // Skip trivially short brands to avoid noise.
      if (normBrand.length < 4) continue;

      // Signal 1: after normalization the labels are identical, but the raw
      // registrable domains differ => visual/homoglyph spoof. Highest confidence.
      if (normCurrent === normBrand && reg !== brandReg) {
        return {
          matchedBrand: brand,
          currentDomain: reg,
          reason: "visual-spoof",
          confidence: "high"
        };
      }

      // Signal 2: contains the brand as a distinct token of a different domain,
      // e.g. "login-paypal.com" or "paypal-secure.com" — but NOT coincidental
      // letters inside an unrelated word like "thepiratebay" containing "ebay".
      if (
        containsToken(regLabel, brandLabel) &&
        normCurrent !== normBrand &&
        reg !== brandReg
      ) {
        return {
          matchedBrand: brand,
          currentDomain: reg,
          reason: "brand-embedded",
          confidence: "medium"
        };
      }

      // Signal 3: very close edit distance (1 or 2 edits) => typosquat,
      // e.g. "gogle.com", "paypa1.com", "amazn.com".
      const dist = editDistance(normCurrent, normBrand);
      if (dist > 0 && dist <= 2 && Math.abs(normCurrent.length - normBrand.length) <= 2) {
        return {
          matchedBrand: brand,
          currentDomain: reg,
          reason: "typosquat",
          confidence: dist === 1 ? "high" : "medium"
        };
      }
    }
    return null;
  }

  // Checks whether any visible password field on the page would submit to a
  // different registrable domain than the page itself (credential exfiltration).
  function analyzeLoginForms(documentRef, pageHostname) {
    const findings = [];
    const pageReg = getRegistrableDomain(pageHostname);
    const forms = documentRef.querySelectorAll("form");
    forms.forEach((form) => {
      const hasPassword = form.querySelector('input[type="password"]');
      if (!hasPassword) return;
      const action = form.getAttribute("action");
      if (!action) return;
      let actionUrl;
      try {
        actionUrl = new URL(action, documentRef.baseURI);
      } catch (e) {
        return;
      }
      if (actionUrl.protocol !== "http:" && actionUrl.protocol !== "https:") return;
      const actionReg = getRegistrableDomain(actionUrl.hostname);
      if (actionReg && actionReg !== pageReg) {
        findings.push({
          pageDomain: pageReg,
          postsTo: actionReg,
          insecure: actionUrl.protocol === "http:"
        });
      }
    });
    return findings;
  }

  // Scans the page for locally-checkable security signals that correlate with
  // credential/token risk. Returns a list of fired signals, each with a weight,
  // and an overall band. IMPORTANT: these are heuristic SIGNALS, not a verdict —
  // labeled "risk signals," never a "trust score," because we cannot actually
  // know a site is malicious from local inspection alone.
  function scanRiskSignals(documentRef, locationRef, userBrands) {
    const signals = [];
    const hostname = locationRef.hostname || "";
    const protocol = locationRef.protocol || "";
    const reg = getRegistrableDomain(hostname);

    // Reuse the lookalike + form analysis as signals.
    const lookalike = analyzeHostname(hostname, userBrands);
    if (lookalike) {
      signals.push({
        id: "lookalike",
        weight: lookalike.confidence === "high" ? 5 : 3,
        label: `Domain resembles “${lookalike.matchedBrand.name}”`,
        detail: "The address imitates a known brand but isn't its real domain."
      });
    }

    const formFindings = analyzeLoginForms(documentRef, hostname);
    if (formFindings.length) {
      const f = formFindings[0];
      signals.push({
        id: "cross-origin-login",
        weight: 5,
        label: `Login form posts to ${f.postsTo}`,
        detail: "A password field here submits to a different domain than this site."
      });
    }

    // Insecure transport — anything you type can be read in transit.
    const isHttp = protocol === "http:";
    if (isHttp && hostname !== "localhost" && !/^[\d.]+$/.test(hostname)) {
      const hasSensitive = !!documentRef.querySelector(
        'input[type="password"], input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="token" i]'
      );
      signals.push({
        id: "insecure-transport",
        weight: hasSensitive ? 5 : 2,
        label: hasSensitive
          ? "Password/token field on an unencrypted (http) page"
          : "Connection is not encrypted (http)",
        detail: hasSensitive
          ? "Credentials entered here can be intercepted in transit."
          : "Data sent to this site is not protected by HTTPS."
      });
    }

    // Punycode / internationalized domain — classic homograph vector.
    if (/(^|\.)xn--/.test(hostname)) {
      signals.push({
        id: "punycode",
        weight: 3,
        label: "Internationalized (punycode) domain",
        detail: "The address uses encoded characters that can mimic Latin letters."
      });
    }

    // Excessive subdomain depth — used to bury a deceptive label.
    const depth = hostname.split(".").length;
    if (depth >= 5) {
      signals.push({
        id: "deep-subdomain",
        weight: 1,
        label: "Unusually long subdomain chain",
        detail: "Many stacked subdomains can hide the site's true owner."
      });
    }

    // Cross-origin password managers aside, a raw-IP host for a login is odd.
    if (/^[\d.]+$/.test(hostname) && documentRef.querySelector('input[type="password"]')) {
      signals.push({
        id: "ip-login",
        weight: 3,
        label: "Login form served from a raw IP address",
        detail: "Legitimate login pages rarely live on a bare IP address."
      });
    }

    const score = signals.reduce((sum, s) => sum + s.weight, 0);
    let band = "low";
    if (score >= 5) band = "high";
    else if (score >= 2) band = "elevated";

    return { domain: reg, band, score, signals };
  }

  function bandTooltip(result) {
    const map = {
      low: "LinkLens: no notable risk signals on this site.",
      elevated: "LinkLens: elevated risk signals — click to review.",
      high: "LinkLens: HIGH risk signals — click to review."
    };
    return map[result.band] || map.low;
  }

  globalThis.LookAlikeCore = {
    PROTECTED_BRANDS,
    getRegistrableDomain,
    normalize,
    editDistance,
    analyzeHostname,
    analyzeLoginForms,
    scanRiskSignals,
    bandTooltip
  };
})();
