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

Made with ❤️ by Apoorva Kumar

## Category

Privacy & Security

## Privacy practices answers (dashboard form)

These are the exact strings entered in the Privacy practices tab.

**Single purpose description:**
LinkLens warns users when a link or website is impersonating a trusted brand
(typosquatting, look-alike characters, or brand-as-decoy domains), and lets users
check a link's reputation on demand. All detection runs locally in the browser.

**storage justification:**
The storage permission saves the user's settings locally on their device: watched
brands they add, sites they mark as trusted, dismissed warnings, an optional
VirusTotal API key the user enters, and a local cache of recent reputation results
to reduce repeat lookups. None of this data is transmitted anywhere.

**Host permission justification (covers BOTH the virustotal.com host and the
broad content-script match, since the in-depth-review warning is about the
content_scripts match pattern):**
The virustotal.com host permission is requested only when the user enables the
optional reputation feature. It is used solely for lookups the user initiates,
with the user's own VirusTotal API key; only a domain name is sent, only on user
action, directly from the user's browser to VirusTotal. No data is sent to the
developer, and the feature is off until the user adds a key.

The content scripts use a broad match (all http/https pages, including subframes)
because the extension's single purpose — warning about phishing and look-alike
links — requires inspecting links on any site the user visits, and inside embedded
frames such as ad frames (a common malvertising vector) and webmail message bodies
like Outlook. Phishing links are not confined to a fixed set of sites, so
protection cannot be limited to an enumerable list. All analysis happens locally
in the browser; page and frame content is never stored or transmitted.

**Remote code:** No, not using remote code. All code is in the package; the only
external request is the optional, user-initiated VirusTotal lookup, which returns
data, not executable code.

**Data usage — categories:** Website content (a domain name is transmitted to
VirusTotal on user action). All other categories: none.

**Data usage certification:** not sold to third parties; not used/transferred
for unrelated purposes; not used for creditworthiness/lending.

## Screenshots used (1280×800)

1. amzn.com — typosquat caught ("One or two letters off from Amazon"), Low risk.
2. wikipedia.org — clean mainstream site, "Goes directly", Low risk.
3. cracksports.me — high-risk catch, "Extremely high risk, 7 flagged of 91".
4. The popup: status, watched brands, and the reputation/key section.
