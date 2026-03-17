# ArchivioMD Verifier
[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2FMountainViewProvisions%2Farchiviomd-verify-browser.svg?type=shield)](https://app.fossa.com/projects/git%2Bgithub.com%2FMountainViewProvisions%2Farchiviomd-verify-browser?ref=badge_shield)


A browser extension that verifies the cryptographic integrity of [ArchivioMD](https://mountainviewprovisions.com/ArchivioMD)-powered posts — checking digital signatures, content hashes, and external transparency log anchors in real time.

---

## Features

- **Automatic verification** — runs silently on every page load and displays a badge indicating the verification status
- **Ed25519 & ECDSA signature verification** — validates DSSE envelopes using WebCrypto (no external service required)
- **Content fingerprinting** — computes a SHA-256 hash of the page's visible text and flags if the content has changed since it was signed
- **Rekor transparency log** — cross-checks signatures against the Sigstore Rekor append-only log
- **RFC 3161 timestamp check** — verifies the existence of a trusted timestamp receipt
- **Four-tier detection fallback** — tries the REST API, then JSON-LD proof blocks, then DOM badge, then `.well-known` presence
- **Context menu** — right-click any page, link, or selected text to manually trigger verification or decode a canary token
- **Verification history** — the popup keeps a local log of previously verified pages

---

## Browser Support

| Browser | Package |
|---|---|
| Chrome, Edge, Opera | `ArchivioMD_ChromeEdgeOpera.zip` |
| Firefox | `ArchivioMD_Firefox.zip` |

Both packages use **Manifest V3**. The Firefox build is identical in functionality, with the necessary Firefox-specific manifest fields (`browser_specific_settings`) and `chrome.storage.session` compatibility guards.

**Minimum versions:** Chrome 102+, Firefox 115+

---

## Installation

### From the Store *(once approved)*

- **Chrome Web Store** — [link to be added]
- **Firefox Add-ons (AMO)** — [link to be added]
- **Opera Add-ons** — [link to be added]

### Manual / Developer Install

**Chrome, Edge, or Opera:**
1. Download and unzip `ArchivioMD_ChromeEdgeOpera.zip`
2. Go to `chrome://extensions` (or `edge://extensions` / `opera://extensions`)
3. Enable **Developer mode**
4. Click **Load unpacked** and select the extracted `ArchivioMD_ChromeEdgeOpera` folder

**Firefox:**
1. Download and unzip `ArchivioMD_Firefox.zip`
2. Go to `about:debugging#/runtime/this-firefox`
3. Click **Load Temporary Add-on** and select any file inside the extracted folder

---

## How It Works

When you visit a page, the content script runs a four-tier detection chain:

1. **REST endpoint** — queries `/wp-json/archiviomd/v1/verify?url=…` on the site
2. **JSON-LD proof block** — parses any `<script type="application/ld+json">` tags for a `proof` field
3. **DOM badge** — looks for an `.archivio-post-badge` element with a `data-post-id` attribute
4. **`.well-known` presence** — checks for an ArchivioMD discovery file as a last resort

Once verification data is found, the extension:
- Verifies the Ed25519 or ECDSA signature over the DSSE envelope using **WebCrypto**
- Recomputes the content hash and compares it to the signed value
- Optionally fetches the corresponding **Rekor** log entry to confirm the signature was publicly logged
- Updates the toolbar icon and badge colour to reflect the result

### Badge colours

| Colour | Meaning |
|---|---|
| 🟢 Green | Signature valid, content unchanged |
| 🟡 Yellow | Detected but unable to fully verify (e.g. no public key found, Rekor pending) |
| 🔴 Red | Signature invalid or content has changed since signing |
| ⚪ Grey | Page not detected as an ArchivioMD post |

---

## Permissions

| Permission | Reason |
|---|---|
| `storage` | Caches per-tab verification state and local history |
| `activeTab` | Reads the current tab's URL to display in the popup |
| `tabs` | Listens for tab navigation to reset state on page change |
| `contextMenus` | Adds right-click options to manually verify pages and decode canary tokens |
| `host_permissions: <all_urls>` | Needed to query the REST endpoint and Rekor log on any site |

---

## Repository Structure

```
ArchivioMD_ChromeEdgeOpera/
├── manifest.json
├── background/
│   └── background.js      # Service worker — state management, badge, context menu
├── content/
│   └── content.js         # Injected into pages — detection and fingerprinting
├── popup/
│   ├── popup.html         # Extension popup UI
│   └── popup.js           # Popup logic — renders verification results
├── verify/
│   ├── verify.js          # Crypto module — Ed25519, ECDSA, DSSE, Rekor, TSR
│   └── openpgp.min.js     # OpenPGP.js library (bundled)
└── icons/                 # Extension icons (PNG + SVG, all sizes)

ArchivioMD_Firefox/
└── (identical structure, Firefox-compatible manifest and background.js)
```

---

## Privacy

All verification is performed **locally in your browser**. The only outbound requests made are:

- To the **site you are visiting** (to call its own REST endpoint)
- To the **Rekor public log** at `https://rekor.sigstore.dev` (optional, to confirm log inclusion)
- To check for an RFC 3161 **timestamp receipt** at the URL embedded in the signed data

No data about your browsing is sent to ArchivioMD or any third party.

---



---

## Links

- Website: [https://mountainviewprovisions.com/ArchivioMD](https://mountainviewprovisions.com/ArchivioMD)
- Rekor transparency log: [https://rekor.sigstore.dev](https://rekor.sigstore.dev)


## License
[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2FMountainViewProvisions%2Farchiviomd-verify-browser.svg?type=large)](https://app.fossa.com/projects/git%2Bgithub.com%2FMountainViewProvisions%2Farchiviomd-verify-browser?ref=badge_large)