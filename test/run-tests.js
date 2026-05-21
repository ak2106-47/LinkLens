// Dependency-free unit tests for the detection engine.
// Run with: node test/run-tests.js
globalThis = global;
require("../lookalike.js");
const C = globalThis.LookAlikeCore;

const hostnameCases = [
  ["paypaI.com", true, "capital-i spoof of paypal"],
  ["paypal.com", false, "real paypal"],
  ["www.paypal.com", false, "real paypal w/ www"],
  ["gogle.com", true, "typo of google"],
  ["google.com", false, "real google"],
  ["amazn.com", true, "typo of amazon"],
  ["login-paypal.com", true, "brand embedded"],
  ["paypal.secure-login.com", true, "brand in subdomain of other"],
  ["github.com", false, "unrelated legit site"],
  ["wikipedia.org", false, "unrelated legit site"],
  ["chase.com", false, "real chase"],
  ["chasee.com", true, "typo of chase"],
  ["microsoft.com", false, "real microsoft"],
  ["rnicrosoft.com", true, "rn->m spoof of microsoft"],
  ["netflix.com", false, "real netflix"],
  ["accounts.google.com", false, "real google subdomain"],
  ["cloud.microsoft", false, "legit Microsoft-owned domain (allowlist)"],
  ["thepiratebay.org", false, "ebay substring coincidence (token boundary)"],
  ["paypal-secure.com", true, "paypal as distinct token"],
  // New brand coverage — should flag
  ["venmo-login.com", true, "brand embedded (venmo)"],
  ["paypa1.com", true, "digit-1 spoof of paypal"],
  ["citibank-secure.com", true, "brand embedded (citi)"],
  ["coinbsae.com", true, "transposition typo of coinbase"],
  ["arnazon.com", true, "rn->m spoof of amazon"],
  ["github.secure-login.net", true, "github in subdomain of other"],
  ["spotify.com", false, "real spotify"],
  ["kraken.com", false, "real kraken"],
  ["ebay.com", false, "real ebay"],
  ["adobe.com", false, "real adobe"],
  // Legit sites that are superficially near a brand but must stay clean
  ["target.com", false, "real target (not a spoof)"],
  ["reddit.com", false, "real reddit"],
  ["proton.me", false, "real protonmail"],
];

let pass = 0, fail = 0;
console.log("— hostname detection —");
for (const [host, shouldFlag, label] of hostnameCases) {
  const r = C.analyzeHostname(host, []);
  const ok = (!!r) === shouldFlag;
  console.log(`${ok ? "PASS" : "FAIL"}  ${host.padEnd(28)} ${label}`);
  ok ? pass++ : fail++;
}

// user-added brand
console.log("— user-added brand —");
const r2 = C.analyzeHostname("my-bnk.com", [{ name: "My Bank", domain: "mybank.com" }]);
const ok2 = !!r2;
console.log(`${ok2 ? "PASS" : "FAIL"}  user brand typosquat detected`);
ok2 ? pass++ : fail++;

// risk scanner — minimal DOM/location stubs
console.log("— risk signal scanner —");
function fakeDoc(formObjs, sensitiveSelectorsPresent) {
  return {
    baseURI: "http://x/",
    querySelector: (sel) => (sensitiveSelectorsPresent ? {} : null),
    querySelectorAll: () => formObjs.map((f) => ({
      querySelector: (s) => (s.includes("password") ? (f.pw ? {} : null) : null),
      getAttribute: (a) => (a === "action" ? f.action : null)
    }))
  };
}
const riskCases = [
  {
    name: "https clean site -> low",
    doc: fakeDoc([], false),
    loc: { hostname: "example.org", protocol: "https:" },
    expectBand: "low"
  },
  {
    name: "http page with password -> high",
    doc: fakeDoc([{ pw: true, action: "/login" }], true),
    loc: { hostname: "shop.example", protocol: "http:" },
    expectBand: "high"
  },
  {
    name: "cross-origin login form -> high",
    doc: fakeDoc([{ pw: true, action: "https://evil.com/steal" }], true),
    loc: { hostname: "mysite.com", protocol: "https:" },
    expectBand: "high"
  },
  {
    name: "punycode domain -> elevated",
    doc: fakeDoc([], false),
    loc: { hostname: "xn--pypal-4ve.com", protocol: "https:" },
    expectBand: "elevated"
  }
];
for (const t of riskCases) {
  const res = C.scanRiskSignals(t.doc, t.loc, []);
  const ok = res.band === t.expectBand;
  console.log(`${ok ? "PASS" : "FAIL"}  ${t.name.padEnd(40)} band=${res.band}`);
  ok ? pass++ : fail++;
}

// link-hover band classification (mirrors linkhover.localReadFor logic)
console.log("— link-hover band classification —");
function hoverBand(hostname, pageHost) {
  const reg = C.getRegistrableDomain(hostname);
  const finding = C.analyzeHostname(hostname, []);
  const signals = [];
  if (finding) signals.push({ level: finding.confidence === "high" ? "high" : "med" });
  if (/(^|\.)xn--/.test(hostname)) signals.push({ level: "med" });
  const pageReg = C.getRegistrableDomain(pageHost);
  if (reg && pageReg && reg !== pageReg) signals.push({ level: "low" });
  if (signals.some((s) => s.level === "high")) return "high";
  if (signals.some((s) => s.level === "med")) return "med";
  return signals.length ? "info" : "clean";
}
const hoverCases = [
  ["paypaI.com", "mysite.com", "high"],
  ["xn--pypal-4ve.com", "mysite.com", "med"],
  ["github.com", "github.com", "clean"],
  ["example.org", "mysite.com", "info"]
];
for (const [h, p, exp] of hoverCases) {
  const got = hoverBand(h, p);
  const ok = got === exp;
  console.log(`${ok ? "PASS" : "FAIL"}  hover ${h.padEnd(20)} on ${p.padEnd(14)} -> ${got}`);
  ok ? pass++ : fail++;
}

// link text vs destination mismatch (phishing tell)
console.log("— link text/destination mismatch —");
function mismatch(labelText, destHost) {
  const reg = C.getRegistrableDomain(destHost);
  const m = labelText.toLowerCase().match(/([a-z0-9-]+\.)+[a-z]{2,}/);
  if (m) { const tReg = C.getRegistrableDomain(m[0]); if (tReg && reg && tReg !== reg) return true; }
  return false;
}
const mmCases = [
  ["paypal.com", "evil.com", true, "text claims paypal, goes to evil"],
  ["Click here", "nytimes.com", false, "no domain in text"],
  ["nytimes.com", "nytimes.com", false, "text matches destination"],
  ["amazon.com", "amazon.com.fake.ru", true, "text amazon, goes elsewhere"]
];
for (const [label, host, exp, desc] of mmCases) {
  const got = mismatch(label, host);
  const ok = got === exp;
  console.log(`${ok ? "PASS" : "FAIL"}  ${desc}`);
  ok ? pass++ : fail++;
}

// regression: social handles / paths must NOT be flagged as domain mismatches
console.log("— mismatch false-positive guards —");
const COMMON_TLDS = ["com","org","net","io","co","in","app","dev","ai","me","tv","gg","to","uk","ca"];
function mismatchGuarded(labelText, destHost, destPath) {
  const label = labelText.trim().toLowerCase();
  const domainOnly = label.replace(/^https?:\/\//, "").replace(/^www\./, "").replace(/\/.*$/, "");
  const looksLikeBareDomain = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domainOnly);
  const textTld = domainOnly.split(".").pop();
  if (!looksLikeBareDomain || !COMMON_TLDS.includes(textTld)) return false;
  const reg = C.getRegistrableDomain(destHost);
  const textReg = C.getRegistrableDomain(domainOnly);
  const inPath = (destPath || "").toLowerCase().includes(domainOnly);
  return !!(textReg && reg && textReg !== reg && !inPath);
}
const guardCases = [
  ["royalchallengers.bengaluru", "instagram.com", "/royalchallengers.bengaluru/", false, "IG handle not flagged"],
  ["user.name", "instagram.com", "/user.name/", false, "handle as path not flagged"],
  ["paypal.com", "evil-site.com", "/login", true, "real domain spoof still flagged"],
  ["some.bengaluru", "instagram.com", "/other", false, "fake TLD bengaluru not treated as domain"]
];
for (const [label, host, path, exp, desc] of guardCases) {
  const got = mismatchGuarded(label, host, path);
  const ok = got === exp;
  console.log(`${ok ? "PASS" : "FAIL"}  ${desc}`);
  ok ? pass++ : fail++;
}

// reputation score mapping (provider logic, no network)
console.log("— reputation score mapping —");
const store = {};
global.chrome = global.chrome || { storage: { local: {
  get: (keys, cb) => { const o = {}; (Array.isArray(keys) ? keys : [keys]).forEach((k) => { if (k in store) o[k] = store[k]; }); cb(o); },
  set: (obj, cb) => { Object.assign(store, obj); cb && cb(); }
}}};
require("../reputation.js");
const VT = globalThis.Reputation._providers.virustotal;
const repCases = [
  ["clean -> low", { last_analysis_stats: { harmless: 70, malicious: 0, suspicious: 0, undetected: 5 } }, "low"],
  ["one malicious -> medium (lone flag)", { last_analysis_stats: { harmless: 65, malicious: 1, suspicious: 0, undetected: 2 } }, "medium"],
  ["two malicious -> high", { last_analysis_stats: { harmless: 64, malicious: 2, suspicious: 0, undetected: 2 } }, "high"],
  ["five malicious -> extreme", { last_analysis_stats: { harmless: 60, malicious: 6, suspicious: 0, undetected: 2 } }, "extreme"],
  ["suspicious only -> medium", { last_analysis_stats: { harmless: 70, malicious: 0, suspicious: 1, undetected: 2 } }, "medium"],
  ["no data -> unknown", { last_analysis_stats: { harmless: 0, malicious: 0, suspicious: 0, undetected: 0 } }, "unknown"]
];
for (const [label, attrs, expect] of repCases) {
  const s = VT.toScore(attrs);
  const ok = s.band === expect;
  console.log(`${ok ? "PASS" : "FAIL"}  ${label.padEnd(40)} score=${s.score} band=${s.band}`);
  ok ? pass++ : fail++;
}

// auto-check guardrails (no real network; verifies gating only)
console.log("— auto-check guardrails —");
const R = globalThis.Reputation;
(async () => {
  // clean site is never auto-checked
  const a = await R.autoCheckIfRisky("example.com", "low");
  const okA = a.skipped && a.reason === "not-risky";
  console.log(`${okA ? "PASS" : "FAIL"}  low-band site is skipped`);
  okA ? pass++ : fail++;

  // risky site with no key is skipped (no key set in this stub)
  const b = await R.autoCheckIfRisky("evil.example", "high");
  const okB = b.skipped && (b.reason === "no-key" || b.reason === "auto-off");
  console.log(`${okB ? "PASS" : "FAIL"}  risky site without key/opt-in is skipped (${b.reason})`);
  okB ? pass++ : fail++;

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();