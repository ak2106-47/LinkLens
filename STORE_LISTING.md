# Chrome Web Store — Listing Copy

Copy-paste these into the Developer Dashboard. Replace bracketed placeholders.

## Name (≤ 45 chars)

LinkLens — Phishing Link Warner

## Short description (≤ 132 chars)

Warns you when a link or site impersonates a trusted brand, and checks link
reputation on demand. Privacy-first, local by default.

## Detailed description

Phishing works because fake links look almost right. LinkLens watches the
links you hover and the sites you land on, and speaks up when something is
pretending to be a brand you trust.

Hover any link to instantly see:
• whether it resembles a known brand — typosquats (gogle.com), look-alike
  characters (paypaI.com), or brand-as-decoy names (login-paypal.com)
• whether it goes straight to its destination or redirects through a shortener
• punycode, raw-IP, unencrypted-http, and risky-TLD warnings
• the real, de-cluttered destination (tracking parameters removed)

All of that is computed on your device — no network, no accounts, no tracking.

Want a deeper check? Click "Check security of this link" to look the domain up
against 90+ security engines via VirusTotal. You bring your own free API key,
it's stored only on your device, and lookups happen only when you ask — so
nothing is sent automatically as you browse.

Privacy by design:
• Local by default — detection runs entirely in your browser.
• No analytics, no tracking, no remote code, no developer server.
• The only optional outbound call is a VirusTotal lookup you initiate, sending
  just a domain name.

Where it works: regular web pages, social feeds, and Outlook web email. Note
that Gmail and some ad networks sandbox their content in a way that blocks all
browser extensions from reading those links — see the listing's notes.

## Category

Privacy & Security

## Privacy practices answers (dashboard form)

- **Single purpose:** Warn users when a link or site impersonates a trusted
  brand, and optionally check a link's reputation on demand.
- **Permission — storage:** Saves the user's watched brands, trusted sites,
  dismissed warnings, optional API key, and a local reputation cache.
- **Permission — optional host (virustotal.com):** Requested only when the user
  enables the reputation feature; used solely for user-initiated lookups with
  the user's own key.
- **Why content scripts run in all frames:** The link-hover safety check must
  read links inside embedded frames — notably ad frames (a common malvertising
  vector) and webmail message bodies (e.g. Outlook). The page-level warning
  banner runs only in the top frame. Frame content is analyzed in memory and is
  never stored or transmitted.
- **Remote code:** None.
- **Data collection / transmission:** By default none. One optional feature,
  off by default and enabled only with the user's own VirusTotal key, sends a
  domain name to VirusTotal — either on a manual click or, if the user turns on
  auto-check, automatically but only for sites already flagged risky by local
  checks. No data is sent to the developer.
- **Data usage certification:** not sold to third parties; not used/transferred
  for unrelated purposes; not used for creditworthiness/lending.

## Screenshots to capture (1280×800 or 640×400)

1. The hover tooltip on a normal link (green "Goes directly", Low risk).
2. The hover tooltip on a redirect/shortened link (amber "Redirects").
3. The page-level impersonation banner on a look-alike site.
4. The popup: status, watched brands, and the reputation/key section.
