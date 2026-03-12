/**
 * ArchivioMD Verifier — Content Script
 *
 * Implements the four-tier fallback chain for detecting and gathering
 * verification data from ArchivioMD-powered sites:
 *
 *  Tier 1 — REST endpoint  (/wp-json/archiviomd/v1/verify?url=…)
 *  Tier 2 — JSON-LD proof block (<script type="application/ld+json">)
 *  Tier 3 — DOM badge      (.archivio-post-badge[data-post-id])
 *  Tier 4 — .well-known presence only
 *
 * After any successful detection, the script also:
 *  - Computes a DOM content fingerprint (SHA-256 of stripped visible text)
 *  - Compares against the cached fingerprint for this URL
 *  - Flags dom_changed=true in the result if the content has changed
 *  - Caches the new fingerprint and appends to the local history log
 */

(async function archiviomdVerifier() {
  if (window !== window.top) return;
  if (!location.href.startsWith('http')) return;
  if (location.hostname === 'localhost' && !location.port) return;

  const siteOrigin = location.origin;
  const currentUrl = location.href;

  sendToBackground({ type: 'VERIFICATION_STARTED' });

  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === 'REVERIFY') runVerification();
  });

  await runVerification();

  // ── Main verification runner ──────────────────────────────────────────────

  async function runVerification() {
    let result = null;

    result = await tryRestEndpoint();
    if (result) { await finaliseResult(result); return; }

    result = await tryJsonLd();
    if (result) { await finaliseResult(result); return; }

    result = await tryDomBadge();
    if (result) { await finaliseResult(result); return; }

    result = await tryWellKnownDetection();
    await finaliseResult(result || { tier: 'none', detected: false });
  }

  // ── Tier 1 ────────────────────────────────────────────────────────────────

  async function tryRestEndpoint() {
    const endpoint = `${siteOrigin}/wp-json/archiviomd/v1/verify`;
    try {
      const resp = await fetchWithTimeout(
        `${endpoint}?url=${encodeURIComponent(currentUrl)}`, 4000
      );
      if (!resp.ok) return null;
      const data = await resp.json();
      if (!data?.post_id) return null;
      return { tier: 'rest', detected: true, raw: data, source: endpoint };
    } catch (_) { return null; }
  }

  // ── Tier 2 ────────────────────────────────────────────────────────────────

  async function tryJsonLd() {
    const scripts = document.querySelectorAll('script[type="application/ld+json"]');
    for (const script of scripts) {
      try {
        const parsed = JSON.parse(script.textContent);
        const items  = Array.isArray(parsed) ? parsed : [parsed];
        for (const item of items) {
          if (item?.proof) return buildJsonLdResult(item);
          if (item?.['@graph']) {
            for (const node of item['@graph']) {
              if (node?.proof) return buildJsonLdResult(node);
            }
          }
        }
      } catch (_) { continue; }
    }
    return null;
  }

  function buildJsonLdResult(ldItem) {
    return {
      tier: 'jsonld', detected: true,
      raw: {
        proof:        ldItem.proof,
        type:         ldItem['@type']     || null,
        id:           ldItem['@id']       || null,
        identifier:   ldItem.identifier   || null,
        dateModified: ldItem.dateModified || null,
      },
      source: 'JSON-LD in page head',
    };
  }

  // ── Tier 3 ────────────────────────────────────────────────────────────────

  async function tryDomBadge() {
    const badge = document.querySelector('[data-post-id]');
    if (!badge) return null;
    const postId = badge.getAttribute('data-post-id');
    if (!postId || isNaN(parseInt(postId, 10))) return null;

    let pubKeyHex = null;
    try {
      const pkResp = await fetchWithTimeout(
        `${siteOrigin}/.well-known/ed25519-pubkey.txt`, 3000
      );
      if (pkResp.ok) pubKeyHex = (await pkResp.text()).trim();
    } catch (_) {}

    return {
      tier: 'badge', detected: true,
      raw: {
        post_id:            parseInt(postId, 10),
        badge_status:       badge.classList.contains('verified')
                              ? 'verified'
                              : badge.classList.contains('unverified')
                                ? 'unverified' : 'not_signed',
        ed25519_pubkey_hex: pubKeyHex,
      },
      source: 'DOM badge element',
    };
  }

  // ── Tier 4 ────────────────────────────────────────────────────────────────

  async function tryWellKnownDetection() {
    const probes = [
      `${siteOrigin}/.well-known/ed25519-pubkey.txt`,
      `${siteOrigin}/wp-json/archiviomd/v1/status`,
      `${siteOrigin}/.well-known/archiviomd-dns.json`,
    ];
    const features = {};

    // Run all probes in parallel — sequential fetches with individual 3s timeouts
    // could block the content script for up to 9 seconds total.
    const results = await Promise.allSettled(
      probes.map(url => fetchWithTimeout(url, 3000).then(resp => ({ url, resp })))
    );

    for (const settled of results) {
      if (settled.status !== 'fulfilled') continue;
      const { url, resp } = settled.value;
      if (!resp.ok) continue;
      try {
        if (url.includes('ed25519-pubkey')) {
          const text = (await resp.text()).trim();
          if (text.length === 64 && /^[0-9a-f]+$/i.test(text)) {
            features.ed25519 = true; features.ed25519_pubkey = text;
          }
        } else if (url.includes('archiviomd/v1/status')) {
          const json = await resp.json();
          if (json?.archiviomd) {
            features.status_endpoint = true;
            features.plugin_version  = json.version;
            Object.assign(features, json.features || {});
          }
        } else if (url.includes('archiviomd-dns.json')) {
          const json = await resp.json();
          if (json?.version === 'amd1' || json?.records) features.dane = true;
        }
      } catch (_) { continue; }
    }

    const detected = Object.keys(features).length > 0;
    if (!detected) return null;
    return { tier: 'wellknown', detected: true, raw: { features }, source: '.well-known probes' };
  }

  // ── DOM fingerprint + change detection ───────────────────────────────────

  async function computePageFingerprint() {
    try {
      let clean = document.documentElement.outerHTML
        .replace(/<script[\s\S]*?<\/script>/gi, '')
        .replace(/<style[\s\S]*?<\/style>/gi, '')
        .replace(/<[^>]+>/g, ' ')
        // strip canary steganographic characters
        .replace(/\u200B/g, '').replace(/\u200C/g, '')
        .replace(/\u2009/g, ' ').replace(/\u00AD/g, '')
        .replace(/\u2019/g, "'")
        // decode entities
        .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
        .replace(/&quot;/g, '"').replace(/&#039;/g, "'").replace(/&nbsp;/g, ' ');

      clean = clean.split('\n').map(l => l.trim()).filter(l => l.length > 0).join('\n').trim();

      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(clean));
      return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
    } catch (_) { return null; }
  }

  async function checkAndUpdateFingerprint() {
    const fingerprint = await computePageFingerprint();
    if (!fingerprint) return { dom_fingerprint: null, dom_changed: false };

    const storageKey = `dom:${currentUrl}`;
    const now        = Date.now();

    let cached = null;
    try {
      const result = await chrome.storage.local.get(storageKey);
      cached = result[storageKey] || null;
    } catch (_) {}

    const isNew   = !cached;
    const changed = cached && cached.fingerprint !== fingerprint;

    const entry = {
      fingerprint,
      first_seen_at:    isNew   ? now : cached.first_seen_at,
      last_seen_at:     now,
      changed_at:       changed ? now : (cached?.changed_at || null),
      prev_fingerprint: changed ? cached.fingerprint : (cached?.prev_fingerprint || null),
    };

    try { await chrome.storage.local.set({ [storageKey]: entry }); } catch (_) {}

    return {
      dom_fingerprint:   fingerprint,
      dom_changed:       changed,
      dom_changed_at:    entry.changed_at ? new Date(entry.changed_at).toISOString() : null,
      dom_first_seen_at: new Date(entry.first_seen_at).toISOString(),
    };
  }

  // ── History logging ───────────────────────────────────────────────────────

  async function appendToHistory(state, tier) {
    const histKey = `history:${siteOrigin}`;
    let log = [];
    try {
      const stored = await chrome.storage.local.get(histKey);
      log = stored[histKey] || [];
    } catch (_) {}

    log.unshift({ url: currentUrl, state, tier, ts: Date.now() });
    if (log.length > 50) log = log.slice(0, 50);

    try { await chrome.storage.local.set({ [histKey]: log }); } catch (_) {}
  }

  // ── Result finaliser ──────────────────────────────────────────────────────

  async function finaliseResult(result) {
    if (result?.detected) {
      const [fingerprintInfo] = await Promise.all([
        checkAndUpdateFingerprint(),
        appendToHistory(computeIconState(result), result.tier),
      ]);
      result.dom_info = fingerprintInfo;
    }
    postResult(result);
  }

  // ── Result posting ────────────────────────────────────────────────────────

  function postResult(result) {
    const state = computeIconState(result);
    sendToBackground({ type: 'VERIFICATION_RESULT', state, data: result });
  }

  function computeIconState(result) {
    if (!result?.detected) return 'grey';

    if (result.tier === 'rest') {
      const d          = result.raw;
      const hashOk     = d?.hash?.verified === true;
      const hashFailed = d?.hash?.verified === false && d?.hash?.available;
      const sigOk      = d?.ed25519?.verified || d?.ecdsa?.verified || d?.slhdsa?.verified;
      const sigFailed  = (
        (d?.ed25519?.available && d?.ed25519?.verified === false) ||
        (d?.ecdsa?.available   && d?.ecdsa?.verified   === false) ||
        (d?.slhdsa?.available  && d?.slhdsa?.verified  === false)
      );
      if (hashFailed || sigFailed) return 'red';
      if (hashOk || sigOk)         return 'green';
      return 'yellow';
    }

    if (result.tier === 'jsonld') return 'yellow';
    if (result.tier === 'badge') {
      const s = result.raw?.badge_status;
      if (s === 'verified')   return 'green';
      if (s === 'unverified') return 'red';
      return 'yellow';
    }
    if (result.tier === 'wellknown') return 'yellow';
    return 'grey';
  }

  // ── Utility ───────────────────────────────────────────────────────────────

  function sendToBackground(message) {
    try {
      chrome.runtime.sendMessage(message, () => { void chrome.runtime.lastError; });
    } catch (_) {}
  }

  function fetchWithTimeout(url, ms) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), ms);
    return fetch(url, {
      signal: controller.signal, credentials: 'omit',
      headers: { 'Accept': 'application/json, text/plain, */*' },
    }).finally(() => clearTimeout(timer));
  }

})();
