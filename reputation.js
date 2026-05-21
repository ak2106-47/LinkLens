// reputation.js
// Opt-in external reputation lookup. DORMANT unless the user has saved an API
// key. Designed around VirusTotal's free tier (4 lookups/min), so:
//   - lookups are on-demand only (never automatic per page load)
//   - results are cached locally to avoid repeat calls
//   - a daily usage counter helps the user stay within quota
// The provider is isolated behind a small interface so other sources
// (e.g. Google Safe Browsing) can be added without touching the UI.

(function () {
  "use strict";

  const KEY_APIKEY = "vtApiKey";
  const KEY_CACHE = "repCache";
  const KEY_USAGE = "repUsage";
  const KEY_AUTO = "repAutoCheck";
  const KEY_LASTCALL = "repLastCallAt";
  const CACHE_TTL_MS = 1000 * 60 * 60 * 12; // 12h; reputation changes slowly
  const SOFT_DAILY_LIMIT = 480; // VT free tier ~500/day; warn before the ceiling
  const AUTO_DAILY_LIMIT = 200; // stricter ceiling for automatic lookups
  const MIN_CALL_GAP_MS = 16000; // ~<4/min; spaces out burst auto-lookups

  // --- VirusTotal provider -------------------------------------------------
  // Computes band + display score from raw engine counts. Kept separate so it
  // can be re-applied to cached raw counts — this means tuning the thresholds
  // takes effect immediately, even for already-cached results.
  function computeBand(counts) {
    const malicious = counts.malicious || 0;
    const suspicious = counts.suspicious || 0;
    const harmless = counts.harmless || 0;
    const undetected = counts.undetected || 0;
    const total = malicious + suspicious + harmless + undetected;

    let score;
    if (total === 0) {
      score = 50; // no engine data => genuinely unknown, not "safe"
    } else {
      const bad = malicious + suspicious * 0.5;
      score = Math.round(Math.max(0, Math.min(100, 100 - (bad / total) * 100)));
    }

    let band = "unknown";
    if (total > 0) {
      // Be robust to a single overzealous engine: one malicious flag out of
      // ~90 is usually a false positive on a major site. Require corroboration
      // (2+ malicious) for high/extreme; treat a lone flag as medium.
      if (malicious >= 5) band = "extreme";
      else if (malicious >= 2) band = "high";
      else if (malicious === 1 || suspicious >= 1 || score < 80) band = "medium";
      else band = "low";
    }

    if (band === "extreme") score = Math.min(score, 15);
    else if (band === "high") score = Math.min(score, 35);
    else if (band === "medium") score = Math.min(score, 70);

    return { score, band, malicious, suspicious, harmless, undetected, total };
  }

  const VirusTotalProvider = {
    id: "virustotal",
    name: "VirusTotal",

    // Maps VT's analysis stats + community reputation onto a band + score.
    // This is a transparent transform of the provider's own data, shown under
    // a "Security signals" label — never presented as our own verdict.
    toScore(attributes) {
      const stats = (attributes && attributes.last_analysis_stats) || {};
      const computed = computeBand({
        malicious: stats.malicious || 0,
        suspicious: stats.suspicious || 0,
        harmless: stats.harmless || 0,
        undetected: stats.undetected || 0
      });
      return Object.assign(computed, {
        community: (attributes && attributes.reputation) || 0
      });
    },

    async lookup(domain, apiKey) {
      const url = "https://www.virustotal.com/api/v3/domains/" + encodeURIComponent(domain);
      const resp = await fetch(url, { headers: { "x-apikey": apiKey } });
      if (resp.status === 401) throw new Error("Invalid API key.");
      if (resp.status === 429) throw new Error("Rate limit reached. Wait a minute and try again.");
      if (!resp.ok) throw new Error("Lookup failed (HTTP " + resp.status + ").");
      const json = await resp.json();
      const attributes = json && json.data && json.data.attributes;
      if (!attributes) throw new Error("Unexpected response from provider.");
      return this.toScore(attributes);
    }
  };

  const PROVIDERS = { virustotal: VirusTotalProvider };

  // --- Storage helpers -----------------------------------------------------
  function getLocal(keys) {
    return new Promise((resolve) => chrome.storage.local.get(keys, resolve));
  }
  function setLocal(obj) {
    return new Promise((resolve) => chrome.storage.local.set(obj, resolve));
  }

  function todayStamp() {
    return new Date().toISOString().slice(0, 10);
  }

  async function getUsage() {
    const d = await getLocal([KEY_USAGE]);
    const u = d[KEY_USAGE];
    if (!u || u.date !== todayStamp()) return { date: todayStamp(), count: 0 };
    return u;
  }

  async function bumpUsage() {
    const u = await getUsage();
    u.count += 1;
    await setLocal({ [KEY_USAGE]: u });
    return u;
  }

  // --- Public API ----------------------------------------------------------
  async function isEnabled() {
    const d = await getLocal([KEY_APIKEY]);
    return !!(d[KEY_APIKEY] && d[KEY_APIKEY].trim());
  }

  async function isAutoCheckOn() {
    const d = await getLocal([KEY_AUTO]);
    return !!d[KEY_AUTO];
  }

  async function setAutoCheck(on) {
    await setLocal({ [KEY_AUTO]: !!on });
  }

  async function setApiKey(key) {
    await setLocal({ [KEY_APIKEY]: (key || "").trim() });
  }

  async function getCached(domain) {
    const d = await getLocal([KEY_CACHE]);
    const cache = d[KEY_CACHE] || {};
    const hit = cache[domain];
    if (hit && Date.now() - hit.at < CACHE_TTL_MS) {
      // Recompute band/score from the cached RAW counts using current thresholds,
      // so tuning the bands takes effect immediately instead of being frozen at
      // whatever value was stored when the lookup happened.
      const r = hit.result || {};
      if (typeof r.total === "number") {
        const fresh = computeBand(r);
        return { at: hit.at, result: Object.assign({}, r, fresh) };
      }
      return hit;
    }
    return null;
  }

  async function putCache(domain, result) {
    const d = await getLocal([KEY_CACHE]);
    const cache = d[KEY_CACHE] || {};
    cache[domain] = { at: Date.now(), result };
    // Keep cache bounded.
    const keys = Object.keys(cache);
    if (keys.length > 300) {
      keys.sort((a, b) => cache[a].at - cache[b].at);
      for (let i = 0; i < keys.length - 300; i++) delete cache[keys[i]];
    }
    await setLocal({ [KEY_CACHE]: cache });
  }

  // Returns { result, cached, usage, warnNearLimit } or throws.
  async function checkReputation(domain, opts) {
    opts = opts || {};
    const d = await getLocal([KEY_APIKEY]);
    const apiKey = d[KEY_APIKEY];
    if (!apiKey) throw new Error("No API key set. Add one in settings to enable reputation checks.");

    if (!opts.force) {
      const cached = await getCached(domain);
      if (cached) return { result: cached.result, cached: true, usage: await getUsage() };
    }

    const provider = PROVIDERS[opts.provider || "virustotal"];
    const result = await provider.lookup(domain, apiKey);
    await putCache(domain, result);
    const usage = await bumpUsage();
    return {
      result,
      cached: false,
      usage,
      nearLimit: usage.count >= SOFT_DAILY_LIMIT
    };
  }

  // Automatic, gated lookup used only for sites the local scan already flagged
  // as elevated/high. Returns { result, cached } on success, or { skipped, reason }
  // when a guardrail prevents the call. Never throws on guardrails.
  async function autoCheckIfRisky(domain, localBand) {
    if (localBand !== "elevated" && localBand !== "high") return { skipped: true, reason: "not-risky" };
    const enabled = await isEnabled();
    if (!enabled) return { skipped: true, reason: "no-key" };
    const auto = await isAutoCheckOn();
    if (!auto) return { skipped: true, reason: "auto-off" };

    // Cache first — revisits are free.
    const cached = await getCached(domain);
    if (cached) return { result: cached.result, cached: true };

    // Daily ceiling for automatic calls.
    const usage = await getUsage();
    if (usage.count >= AUTO_DAILY_LIMIT) return { skipped: true, reason: "daily-limit" };

    // Per-call cooldown so several risky tabs can't burst the per-minute limit.
    const d = await getLocal([KEY_LASTCALL]);
    const last = d[KEY_LASTCALL] || 0;
    if (Date.now() - last < MIN_CALL_GAP_MS) return { skipped: true, reason: "cooldown" };

    await setLocal({ [KEY_LASTCALL]: Date.now() });
    try {
      const out = await checkReputation(domain, { force: false });
      return out;
    } catch (e) {
      return { skipped: true, reason: "error", message: e.message };
    }
  }

  globalThis.Reputation = {
    isEnabled,
    isAutoCheckOn,
    setAutoCheck,
    setApiKey,
    checkReputation,
    autoCheckIfRisky,
    getUsage,
    getCached,
    SOFT_DAILY_LIMIT,
    _providers: PROVIDERS // exposed for testing
  };
})();
