# Changelog

All notable changes to LinkLens.

## 2.6.0
- Renamed from "LookAlike Guard" to **LinkLens** to reflect its broader scope:
  it now inspects any link on hover (impersonation, redirects, risk signals) and
  offers on-demand reputation checks, well beyond the original look-alike-domain
  detection.

## 2.5.4
- Reputation cache now stores raw engine counts and recomputes the risk band on
  read, so threshold changes apply immediately instead of being frozen for the
  cache lifetime.

## 2.5.3
- Fixed false positives in brand matching: legitimate brand-owned domains
  (e.g. `cloud.microsoft`) are allowlisted, and brand names are matched on token
  boundaries so coincidental substrings (e.g. "ebay" inside "thepiratebay") are
  no longer flagged. Real brand-embedding (e.g. `citibank-secure.com`) still
  flags.

## 2.5.2
- Tightened link-text-vs-destination mismatch detection so social handles and
  page paths (e.g. an Instagram handle) aren't mistaken for spoofed domains.
- Reputation banding made robust to a single overzealous engine (one malicious
  flag now reads "Medium," not "High").

## 2.5.1
- Hover tooltip now dismisses immediately when the cursor leaves both the link
  and the tooltip, while preserving the link→tooltip path for the check button.

## 2.5.0
- `all_frames` enabled so link-hover works inside embedded frames (ad frames,
  Outlook email). Tiny/hidden frames are skipped; the page banner stays
  top-frame only.

## 2.4.x
- Defensive handling for "extension context invalidated" during development.
- Reverted/re-added `all_frames` after testing email behavior.

## 2.3.0
- Replaced the favicon (unreliable from content scripts) with a directness
  indicator: shows whether a link goes straight to its destination or redirects.
  Removed the `favicon` permission.

## 2.2.x
- Link-hover tooltip redesigned: translucent dark "frosted glass," tighter
  layout, plain-English signals, tracking-parameter stripping, redirect/shortener
  detection, risky-TLD flags.

## 2.1.0
- Added the link-hover safety read and the on-demand "Check security" button.

## 2.0.0
- Added optional VirusTotal reputation checks (bring-your-own-key), with caching,
  rate-limit accounting, and an opt-in auto-check for locally-flagged sites.

## 1.1.0
- Added local "risk signals" (insecure transport, cross-origin login forms,
  punycode, etc.) and a per-tab toolbar tooltip/badge.

## 1.0.0
- Initial release: domain impersonation detection (typosquat, look-alike
  characters, brand-embedding, brand-in-subdomain) with an in-page warning
  banner, watched brands, and trusted sites.
