/**
 * ArchivioMD Verifier — Background Service Worker
 *
 * Responsibilities:
 *  - Receive verification data from content scripts
 *  - Manage per-tab verification state
 *  - Set toolbar badge icon and color
 *  - Handle context menu setup and clicks
 *  - Cache results to avoid re-verifying on every frame navigation
 *  - Route messages between content script and popup
 *  - Expose history read/write for the popup
 */

// ── Icon state constants ──────────────────────────────────────────────────────

const ICON_STATE = {
  GREY:    'grey',
  GREEN:   'green',
  YELLOW:  'yellow',
  RED:     'red',
  LOADING: 'loading',
};

const BADGE_COLORS = {
  grey:    '#9ca3af',
  green:   '#16a34a',
  yellow:  '#d97706',
  red:     '#dc2626',
  loading: '#6366f1',
};

const BADGE_TEXT = {
  grey:    '',
  green:   '✓',
  yellow:  '?',
  red:     '✗',
  loading: '…',
};

// ── Per-tab state store ───────────────────────────────────────────────────────
// tabStates is kept as a write-through cache over chrome.storage.session so
// state survives MV3 service-worker restarts (available since Chrome 102).

const tabStates = new Map();
const pendingCanary = new Map();

(async () => {
  try {
    if (!chrome.storage.session) return;
    const all = await chrome.storage.session.get(null);
    for (const [key, value] of Object.entries(all)) {
      if (key.startsWith('tab:')) {
        const id = parseInt(key.slice(4), 10);
        if (!isNaN(id)) tabStates.set(id, value);
      }
    }
  } catch (_) {}
})();

// ── Context menus ─────────────────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id:       'archiviomd-verify-page',
    title:    'Verify with ArchivioMD',
    contexts: ['page', 'frame'],
  });

  chrome.contextMenus.create({
    id:       'archiviomd-verify-link',
    title:    'Verify linked page with ArchivioMD',
    contexts: ['link'],
  });

  chrome.contextMenus.create({
    id:       'archiviomd-canary-decode',
    title:    'Check for ArchivioMD canary token',
    contexts: ['selection'],
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (!tab) return;

  // ── Canary decode ─────────────────────────────────────────────────────────
  if (info.menuItemId === 'archiviomd-canary-decode') {
    const selectedText = info.selectionText || '';
    if (!selectedText.trim()) return;

    // Store the selected text keyed by tab so the popup can read it.
    pendingCanary.set(tab.id, { text: selectedText, ts: Date.now() });

    const popupUrl = chrome.runtime.getURL('popup/popup.html')
      + '?canary=1'
      + '&tabId=' + tab.id;

    chrome.windows.create({ url: popupUrl, type: 'popup', width: 480, height: 520 });
    return;
  }

  // ── Page / link verify ────────────────────────────────────────────────────
  const targetUrl = (info.menuItemId === 'archiviomd-verify-link')
    ? info.linkUrl
    : (info.frameUrl || info.pageUrl || tab.url);

  const popupUrl = chrome.runtime.getURL('popup/popup.html')
    + '?verify=' + encodeURIComponent(targetUrl)
    + '&tabId='  + tab.id;

  chrome.windows.create({ url: popupUrl, type: 'popup', width: 480, height: 640 });
});

// ── Message handling ──────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender.tab?.id;

  switch (message.type) {

    case 'VERIFICATION_RESULT': {
      if (!tabId) break;
      storeTabState(tabId, message.state, message.data, sender.tab.url);
      applyBadge(tabId, message.state);
      sendResponse({ ok: true });
      break;
    }

    case 'VERIFICATION_STARTED': {
      if (!tabId) break;
      applyBadge(tabId, ICON_STATE.LOADING);
      sendResponse({ ok: true });
      break;
    }

    case 'GET_TAB_STATE': {
      const id     = message.tabId || tabId;
      const stored = tabStates.get(id);
      if (stored) { sendResponse(stored); break; }
      if (!chrome.storage.session) { sendResponse({ state: ICON_STATE.GREY, data: null }); break; }
      chrome.storage.session.get(`tab:${id}`).then(result => {
        const entry = result[`tab:${id}`] || null;
        if (entry) tabStates.set(id, entry);
        sendResponse(entry || { state: ICON_STATE.GREY, data: null });
      }).catch(() => sendResponse({ state: ICON_STATE.GREY, data: null }));
      return true;
    }

    case 'GET_PENDING_CANARY': {
      const id      = message.tabId || tabId;
      const pending = pendingCanary.get(id) || null;
      // Only return once; clear after retrieval.
      if (pending) pendingCanary.delete(id);
      sendResponse(pending);
      break;
    }

    case 'REQUEST_REVERIFY': {
      const id = message.tabId;
      if (!id) { sendResponse({ ok: false }); break; }

      tabStates.delete(id);
      applyBadge(id, ICON_STATE.LOADING);

      chrome.tabs.sendMessage(id, { type: 'REVERIFY' }, () => {
        if (chrome.runtime.lastError) { /* silently ignore */ }
      });
      sendResponse({ ok: true });
      break;
    }

    case 'REKOR_LOOKUP': {
      fetchRekorEntry(message.logIndex)
        .then(result => sendResponse({ ok: true,  data: result }))
        .catch(err   => sendResponse({ ok: false, error: err.message }));
      return true; // async
    }

    // History: retrieve all entries for an origin from chrome.storage.local.
    case 'GET_HISTORY': {
      let safeOrigin = '';
      try { safeOrigin = new URL(message.origin).origin; } catch (_) {}
      if (!safeOrigin || safeOrigin === 'null') { sendResponse({ ok: true, log: [] }); break; }
      const histKey = `history:${safeOrigin}`;
      chrome.storage.local.get(histKey).then(result => {
        sendResponse({ ok: true, log: result[histKey] || [] });
      }).catch(() => sendResponse({ ok: true, log: [] }));
      return true; // async
    }

    // History: clear entries for an origin.
    case 'CLEAR_HISTORY': {
      let safeOrigin = '';
      try { safeOrigin = new URL(message.origin).origin; } catch (_) {}
      if (!safeOrigin || safeOrigin === 'null') { sendResponse({ ok: false }); break; }
      const histKey = `history:${safeOrigin}`;
      chrome.storage.local.remove(histKey).then(() => {
        sendResponse({ ok: true });
      }).catch(() => sendResponse({ ok: false }));
      return true; // async
    }

    default:
      break;
  }

  return false;
});

// ── Tab lifecycle ─────────────────────────────────────────────────────────────

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading' && changeInfo.url) {
    tabStates.delete(tabId);
    if (chrome.storage.session) chrome.storage.session.remove(`tab:${tabId}`).catch(() => {});
    applyBadge(tabId, ICON_STATE.GREY);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabStates.delete(tabId);
  pendingCanary.delete(tabId);
  if (chrome.storage.session) chrome.storage.session.remove(`tab:${tabId}`).catch(() => {});
});

chrome.action.onClicked.addListener((_tab) => {
  // Popup handles itself; kept for completeness.
});

// ── Helpers ───────────────────────────────────────────────────────────────────

function storeTabState(tabId, state, data, url) {
  const entry = { state, data, url, timestamp: Date.now() };
  tabStates.set(tabId, entry);
  if (chrome.storage.session) chrome.storage.session.set({ [`tab:${tabId}`]: entry }).catch(() => {});
}

function applyBadge(tabId, state) {
  const color   = BADGE_COLORS[state] || BADGE_COLORS.grey;
  const text    = BADGE_TEXT[state]   ?? '';
  const base    = (state === ICON_STATE.GREY) ? 'icon-grey' : 'icon';

  chrome.action.setBadgeBackgroundColor({ tabId, color });
  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setIcon({
    tabId,
    path: {
      16: `icons/${base}-16.png`,
      32: `icons/${base}-32.png`,
      48: `icons/${base}-48.png`,
    },
  }).catch(() => {});
}

async function fetchRekorEntry(logIndex) {
  if (!logIndex && logIndex !== 0) throw new Error('No log index provided.');

  const url  = `https://rekor.sigstore.dev/api/v1/log/entries?logIndex=${logIndex}`;
  const resp = await fetch(url, { headers: { 'Accept': 'application/json' } });

  if (!resp.ok) throw new Error(`Rekor API returned HTTP ${resp.status}`);

  const entries = await resp.json();
  const keys    = Object.keys(entries);
  if (!keys.length) throw new Error('No entry found at log index.');

  const entry = entries[keys[0]];

  let artifact = null;
  try {
    const bodyJson = JSON.parse(atob(entry.body));
    artifact = bodyJson?.spec?.data?.hash?.value || bodyJson?.spec?.data?.hash || null;
  } catch (_) {}

  return {
    uuid:            keys[0],
    log_index:       logIndex,
    integrated_time: entry.integratedTime,
    integrated_at:   entry.integratedTime
      ? new Date(entry.integratedTime * 1000).toISOString()
      : null,
    artifact_hash:   artifact,
    verification:    entry.verification || null,
    lookup_url:      `https://search.sigstore.dev/?logIndex=${logIndex}`,
  };
}
