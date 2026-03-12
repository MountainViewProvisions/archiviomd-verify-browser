/**
 * ArchivioMD Verifier — Popup UI
 *
 * Renders verification state into popup.html.
 * Handles both the passive toolbar popup and the context-menu full-verify popup.
 */

(async function initPopup() {

  const app       = document.getElementById('app');
  const headerUrl = document.getElementById('headerUrl');

  // ── Determine mode ─────────────────────────────────────────────────────────
  const params        = new URLSearchParams(location.search);
  const verifyUrl     = params.get('verify');
  const contextTabId  = params.get('tabId') ? parseInt(params.get('tabId'), 10) : null;
  const isContextMenu = !!verifyUrl;
  const isCanaryMode  = params.get('canary') === '1';

  // ── Get active tab ─────────────────────────────────────────────────────────
  let activeTab = null;
  if (!isContextMenu && !isCanaryMode) {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab  = tabs[0] || null;
  }

  const currentUrl = verifyUrl || activeTab?.url || '';
  const tabId      = contextTabId || activeTab?.id;

  headerUrl.textContent = truncateUrl(currentUrl, 50);

  // ── Canary decode mode ─────────────────────────────────────────────────────
  if (isCanaryMode) {
    headerUrl.textContent = 'Canary Token Decoder';
    renderLoading('Decoding canary token…');
    const pending = await new Promise(resolve =>
      chrome.runtime.sendMessage({ type: 'GET_PENDING_CANARY', tabId: contextTabId }, resolve)
    );
    if (!pending?.text) {
      renderError('No selected text found. Try right-clicking selected text again.');
      return;
    }
    const result = ArchivioVerify.decodeCanaryZW(pending.text);
    renderCanaryResult(result, contextTabId);
    return;
  }

  // ── Context menu: full live verification ───────────────────────────────────
  if (isContextMenu) {
    renderLoading('Running full verification…');
    await runFullVerification(currentUrl);
    return;
  }

  // ── Toolbar popup: show cached state ──────────────────────────────────────
  renderLoading('Loading…');
  const stored = await requestTabState(tabId);
  renderState(stored, tabId, currentUrl);

})();

// ── Full verification (context menu flow) ─────────────────────────────────────

async function runFullVerification(pageUrl) {
  let origin;
  try {
    origin = new URL(pageUrl).origin;
  } catch (_) {
    renderError('Invalid page URL — cannot verify.');
    return;
  }

  let report;
  try {
    report = await ArchivioVerify.fullVerification(pageUrl, origin);
  } catch (err) {
    renderError(`Verification failed: ${err.message}`);
    return;
  }

  renderFullReport(report, pageUrl);
}

// ── Rendering ─────────────────────────────────────────────────────────────────

function renderState(stored, tabId, currentUrl) {
  const { state, data } = stored || { state: 'grey', data: null };

  if (!data?.detected) {
    renderNotDetected(currentUrl, tabId);
    return;
  }

  const raw = data?.raw || {};

  switch (data.tier) {
    case 'rest':      renderRestState(raw, state, tabId, currentUrl, data?.dom_info); break;
    case 'jsonld':    renderJsonLdState(raw, state, tabId, currentUrl); break;
    case 'badge':     renderBadgeState(raw, state, tabId, currentUrl); break;
    case 'wellknown': renderWellknownState(raw, state, tabId, currentUrl); break;
    default:          renderNotDetected(currentUrl, tabId); break;
  }
}

// ── REST tier render (full data) ──────────────────────────────────────────────

function renderRestState(data, state, tabId, currentUrl, domInfo) {
  const hash  = data?.hash;
  const ed    = data?.ed25519;
  const slh   = data?.slhdsa;
  const ecdsa = data?.ecdsa;
  const rekor = data?.anchors?.rekor;
  const tsr   = data?.anchors?.rfc3161;
  const feats = data?.plugin?.features || {};

  const statusInfo = getStatusInfo(state);

  let html = `
    <div class="status-banner">
      <div class="status-icon ${state}">${statusInfo.icon}</div>
      <div>
        <div class="status-label ${state}">${statusInfo.label}</div>
        <div class="status-sub">${statusInfo.sub(data)}</div>
      </div>
    </div>
    <div class="body">
  `;

  // ── DOM change warning ──
  if (domInfo?.dom_changed) {
    html += `
      <div class="section" style="border-left:3px solid var(--yellow);padding-left:13px">
        <div class="section-title" style="color:var(--yellow)">⚠ Content Changed</div>
        <div style="font-size:12px;color:var(--muted);line-height:1.5">
          The page's visible content has changed since your last visit
          ${domInfo.dom_changed_at ? `(${formatDate(domInfo.dom_changed_at)})` : ''}.
          If the server still reports the hash as verified, this may indicate
          server-side tampering — consider running a Full Check.
        </div>
      </div>
    `;
  }

  // ── Hash section ──
  if (hash?.available) {
    const hashPill = hash.verified
      ? `<span class="pill green">✓ Verified</span>`
      : `<span class="pill red">✗ Failed</span>`;

    html += `
      <div class="section">
        <div class="section-title">Content Hash</div>
        <div class="row">
          <span class="row-label">Status</span>
          <span class="row-value">${hashPill}</span>
        </div>
        <div class="row">
          <span class="row-label">Algorithm</span>
          <span class="row-value"><span class="algo-chip">${esc(hash.algorithm_label)}</span></span>
        </div>
        ${hash.hmac_mode ? `<div class="row"><span class="row-label" style="color:#fbbf24">⚠ HMAC mode</span><span class="row-value" style="font-size:11px;color:var(--muted)">Secret key required for offline check</span></div>` : ''}
        <div class="hash-display" onclick="copyToClipboard('${esc(hash.hash)}')" title="Click to copy">
          <span class="copy-hint">copy</span>
          ${esc(hash.hash)}
        </div>
      </div>
    `;
  }

  // ── Signatures section ──
  const sigs = [];
  if (ed?.available)    sigs.push({ name: 'Ed25519',    ok: ed.verified,    meta: ed.key_id    ? `keyid: ${ed.key_id.slice(0,12)}…` : null });
  if (slh?.available)   sigs.push({ name: 'SLH-DSA',    ok: slh.verified,   meta: slh.param    || null });
  if (ecdsa?.available) sigs.push({ name: 'ECDSA P-256', ok: ecdsa.verified, meta: 'X.509 cert' });

  if (sigs.length) {
    html += `<div class="section"><div class="section-title">Signatures</div>`;
    for (const sig of sigs) {
      const pill = sig.ok
        ? `<span class="pill green">✓ Valid</span>`
        : `<span class="pill red">✗ Failed</span>`;
      html += `
        <div class="row">
          <div>
            <span class="row-label">${esc(sig.name)}</span>
            ${sig.meta ? `<div style="font-size:10.5px;color:var(--muted);margin-top:1px">${esc(sig.meta)}</div>` : ''}
          </div>
          <span class="row-value">${pill}</span>
        </div>
      `;
    }
    html += `</div>`;
  }

  // ── Anchoring section ──
  const hasAnchors = rekor?.available || tsr?.available;
  if (hasAnchors) {
    html += `<div class="section"><div class="section-title">External Anchors</div>`;

    if (rekor?.available) {
      html += `
        <div class="row">
          <span class="row-label">Rekor (Sigstore)</span>
          <span class="row-value">
            <span class="pill green">Anchored</span>
          </span>
        </div>
        <div id="rekorPanel"></div>
      `;
    }

    if (tsr?.available) {
      html += `
        <div class="row">
          <span class="row-label">RFC 3161 Timestamp</span>
          <span class="row-value">
            <span class="pill green">Timestamped</span>
          </span>
        </div>
        ${tsr.anchored_at ? `<div style="font-size:11px;color:var(--muted);margin-bottom:2px">Anchored: ${formatDate(tsr.anchored_at)}</div>` : ''}
        ${tsr.tsr_url ? `<a class="ext-link" href="${esc(tsr.tsr_url)}" target="_blank">Download .tsr file ↗</a>` : ''}
      `;
    }

    html += `</div>`;
  }

  // ── Active features grid ──
  if (Object.keys(feats).length) {
    html += renderFeaturesGrid(feats);
  }

  // ── Verification file download ──
  const siteOrigin2 = (() => { try { return new URL(currentUrl).origin; } catch(_) { return ''; } })();
  const verifyFileUrl = data?.verification_file_url
    || (data?.post_id && siteOrigin2 ? `${siteOrigin2}/?p=${data.post_id}&archiviomd_verify_file=1` : null);
  if (verifyFileUrl) {
    html += `
      <div class="section">
        <div class="section-title">Verification File</div>
        <div style="font-size:11.5px;color:var(--muted);margin-bottom:6px;line-height:1.5">
          Download the JSON proof file to independently verify or archive this post.
        </div>
        <a class="ext-link" href="${esc(verifyFileUrl)}" target="_blank">⬇ Download verification file (.json) ↗</a>
      </div>
    `;
  }

  html += `</div>`;

  // ── Action buttons ──
  html += `
    <div class="btn-row">
      <button class="btn ghost" id="btnReverify">↺ Re-verify</button>
      <button class="btn ghost" id="btnHistory">History</button>
      <button class="btn primary" id="btnFullVerify">Full Check ↗</button>
    </div>
  `;

  app.innerHTML = html;

  // Bind buttons.
  document.getElementById('btnReverify')?.addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ type: 'REQUEST_REVERIFY', tabId });
    window.close();
  });

  document.getElementById('btnHistory')?.addEventListener('click', async () => {
    try {
      const origin = new URL(currentUrl).origin;
      await renderHistoryPanel(origin, tabId, currentUrl);
    } catch (_) {}
  });

  document.getElementById('btnFullVerify')?.addEventListener('click', () => {
    const url = chrome.runtime.getURL('popup/popup.html')
      + '?verify=' + encodeURIComponent(currentUrl)
      + '&tabId='  + (tabId || '');
    chrome.windows.create({ url, type: 'popup', width: 480, height: 680 });
  });

  // Load Rekor data asynchronously.
  if (rekor?.available && rekor?.log_index != null) {
    loadRekorPanel(rekor.log_index, 'rekorPanel');
  }
}

// ── JSON-LD tier render ───────────────────────────────────────────────────────

function renderJsonLdState(raw, state, tabId, currentUrl) {
  const proof = raw?.proof;

  app.innerHTML = `
    <div class="status-banner">
      <div class="status-icon yellow">◐</div>
      <div>
        <div class="status-label yellow">W3C Data Integrity Proof</div>
        <div class="status-sub">JSON-LD proof found in page head</div>
      </div>
    </div>
    <div class="body">
      <div class="section">
        <div class="section-title">Proof Details</div>
        ${proof?.type     ? `<div class="row"><span class="row-label">Type</span><span class="row-value"><span class="algo-chip">${esc(proof.type)}</span></span></div>` : ''}
        ${proof?.created  ? `<div class="row"><span class="row-label">Created</span><span class="row-value" style="font-size:11px">${formatDate(proof.created)}</span></div>` : ''}
        ${proof?.cryptosuite ? `<div class="row"><span class="row-label">Suite</span><span class="row-value"><span class="algo-chip">${esc(proof.cryptosuite)}</span></span></div>` : ''}
        <div style="margin-top:6px;font-size:11.5px;color:var(--muted)">Full server-verified data available via REST endpoint when enabled.</div>
      </div>
    </div>
    <div class="btn-row">
      <button class="btn ghost" id="btnReverify">↺ Re-check</button>
      <button class="btn primary" id="btnFullVerify">Full Check ↗</button>
    </div>
  `;

  document.getElementById('btnReverify')?.addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ type: 'REQUEST_REVERIFY', tabId });
    window.close();
  });

  document.getElementById('btnFullVerify')?.addEventListener('click', () => {
    const url = chrome.runtime.getURL('popup/popup.html')
      + '?verify=' + encodeURIComponent(currentUrl)
      + '&tabId='  + (tabId || '');
    chrome.windows.create({ url, type: 'popup', width: 480, height: 680 });
  });
}

// ── Badge tier render ─────────────────────────────────────────────────────────

function renderBadgeState(raw, state, tabId, currentUrl) {
  const statusMap = { verified: ['green', '✓', 'Verified'], unverified: ['red', '✗', 'Failed'], not_signed: ['grey', '—', 'Not Signed'] };
  const [color, icon, label] = statusMap[raw?.badge_status] || statusMap.not_signed;

  app.innerHTML = `
    <div class="status-banner">
      <div class="status-icon ${color}">${icon}</div>
      <div>
        <div class="status-label ${color}">${label}</div>
        <div class="status-sub">Detected via ArchivioMD badge · Post #${parseInt(raw.post_id, 10) || '?'}</div>
      </div>
    </div>
    <div class="body">
      <div class="section">
        <div class="section-title">Detection</div>
        <div class="row"><span class="row-label">Method</span><span class="row-value"><span class="pill blue">DOM badge</span></span></div>
        ${raw.ed25519_pubkey_hex ? `<div class="row"><span class="row-label">Ed25519 key</span><span class="row-value" style="font-family:monospace;font-size:10.5px">${esc(raw.ed25519_pubkey_hex.slice(0,16))}…</span></div>` : ''}
        <div style="margin-top:6px;font-size:11.5px;color:var(--muted)">Enable the REST endpoint in ArchivioMD for richer verification data.</div>
      </div>
    </div>
    <div class="btn-row">
      <button class="btn ghost" id="btnReverify">↺ Re-check</button>
      <button class="btn primary" id="btnFullVerify">Full Check ↗</button>
    </div>
  `;

  document.getElementById('btnReverify')?.addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ type: 'REQUEST_REVERIFY', tabId });
    window.close();
  });

  document.getElementById('btnFullVerify')?.addEventListener('click', () => {
    const url = chrome.runtime.getURL('popup/popup.html')
      + '?verify=' + encodeURIComponent(currentUrl)
      + '&tabId='  + (tabId || '');
    chrome.windows.create({ url, type: 'popup', width: 480, height: 680 });
  });
}

// ── .well-known detection only ────────────────────────────────────────────────

function renderWellknownState(raw, state, tabId, currentUrl) {
  const feats = raw?.features || {};
  app.innerHTML = `
    <div class="status-banner">
      <div class="status-icon yellow">◌</div>
      <div>
        <div class="status-label yellow">ArchivioMD Detected</div>
        <div class="status-sub">Found via .well-known probes · page data not yet available</div>
      </div>
    </div>
    <div class="body">
      ${renderFeaturesGrid(feats)}
    </div>
    <div class="btn-row">
      <button class="btn ghost" id="btnReverify">↺ Re-check</button>
      <button class="btn primary" id="btnFullVerify">Full Check ↗</button>
    </div>
  `;

  document.getElementById('btnReverify')?.addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ type: 'REQUEST_REVERIFY', tabId });
    window.close();
  });

  document.getElementById('btnFullVerify')?.addEventListener('click', () => {
    const url = chrome.runtime.getURL('popup/popup.html')
      + '?verify=' + encodeURIComponent(currentUrl)
      + '&tabId='  + (tabId || '');
    chrome.windows.create({ url, type: 'popup', width: 480, height: 680 });
  });
}

// ── Not detected ──────────────────────────────────────────────────────────────

function renderNotDetected(currentUrl, tabId) {
  let hostname = '';
  try { hostname = new URL(currentUrl).hostname; } catch (_) {}

  const subject = encodeURIComponent('Content verification for ' + hostname);
  const body    = encodeURIComponent(
`Hi,

I recently visited ${hostname} and noticed it doesn't use ArchivioMD for content integrity verification.

ArchivioMD is a free WordPress plugin that cryptographically signs and timestamps your posts — giving readers a way to independently confirm that your content hasn't been altered since publication. It's especially useful for news, research, and any content where trust matters.

Plugin: https://mountainviewprovisions.com/ArchivioMD
Browser extension: https://mountainviewprovisions.com/ArchivioMD/extension

I'd love to see verified content on ${hostname}. Happy to help if you have questions.

Best,
[Your name]`
  );

  app.innerHTML = `
    <div class="empty-state" style="padding-bottom:16px">
      <div class="icon">🔓</div>
      <div class="title">No ArchivioMD detected</div>
      <div style="font-size:12px;margin-top:4px">This site does not appear to use ArchivioMD for content verification.</div>
    </div>
    <div class="section">
      <div class="section-title">Promote Verified Content</div>
      <div style="font-size:12px;color:var(--muted);margin-bottom:8px;line-height:1.5">
        Help grow the ecosystem — send the site owner a friendly note about ArchivioMD.
      </div>
      <a class="btn primary" style="display:flex;text-decoration:none;margin-bottom:0"
         href="mailto:?subject=${subject}&body=${body}" target="_blank">
        ✉ Draft outreach email
      </a>
    </div>
    <div class="btn-row">
      <button class="btn ghost" id="btnManualCheck">Manual check</button>
      <button class="btn ghost" id="btnHistory">History</button>
    </div>
  `;

  document.getElementById('btnManualCheck')?.addEventListener('click', () => {
    const url = chrome.runtime.getURL('popup/popup.html')
      + '?verify=' + encodeURIComponent(currentUrl)
      + '&tabId='  + (tabId || '');
    chrome.windows.create({ url, type: 'popup', width: 480, height: 440 });
  });

  document.getElementById('btnHistory')?.addEventListener('click', async () => {
    try {
      const origin = new URL(currentUrl).origin;
      await renderHistoryPanel(origin, tabId, currentUrl);
    } catch (_) {}
  });
}

// ── Full report render (context menu flow) ────────────────────────────────────

function renderFullReport(report, pageUrl) {
  const summary = report.summary || {};
  const steps   = report.steps   || {};
  const rest    = report.rest_data || {};

  const statusInfo = {
    verified: { color: 'green',  icon: '✓', label: 'Fully Verified' },
    failed:   { color: 'red',    icon: '✗', label: 'Verification Failed' },
    partial:  { color: 'yellow', icon: '◐', label: 'Partially Verified' },
    detected: { color: 'yellow', icon: '◌', label: 'ArchivioMD Detected' },
    unknown:  { color: 'grey',   icon: '?', label: 'Unknown' },
    not_archiviomd: { color: 'grey', icon: '–', label: 'Not an ArchivioMD site' },
  }[summary.status] || { color: 'grey', icon: '?', label: 'Unknown' };

  let html = `
    <div class="status-banner">
      <div class="status-icon ${statusInfo.color}">${statusInfo.icon}</div>
      <div>
        <div class="status-label ${statusInfo.color}">${statusInfo.label}</div>
        <div class="status-sub">Full live verification · ${truncateUrl(pageUrl, 42)}</div>
      </div>
    </div>
    <div class="body">
  `;

  // Issues
  if (summary.issues?.length) {
    html += `<div class="section">`;
    for (const issue of summary.issues) {
      html += `<div class="issue">${esc(issue)}</div>`;
    }
    html += `</div>`;
  }

  // Hash step
  if (steps.hash) {
    const h = steps.hash;
    html += `
      <div class="section">
        <div class="section-title">Content Hash</div>
        <div class="row">
          <span class="row-label">Status</span>
          <span class="row-value">${h.server_verified ? '<span class="pill green">✓ Verified</span>' : '<span class="pill red">✗ Failed</span>'}</span>
        </div>
        <div class="row">
          <span class="row-label">Algorithm</span>
          <span class="row-value"><span class="algo-chip">${esc(h.algorithm || '—')}</span></span>
        </div>
        ${h.hmac_mode ? '<div class="row"><span class="row-label" style="color:#fbbf24">⚠ HMAC mode</span></div>' : ''}
        ${h.note ? `<div style="font-size:11px;color:var(--muted);margin-top:4px">${esc(h.note)}</div>` : ''}
        ${rest?.hash?.hash ? `<div class="hash-display" onclick="copyToClipboard('${esc(rest.hash.hash)}')" title="Click to copy"><span class="copy-hint">copy</span>${esc(rest.hash.hash)}</div>` : ''}
      </div>
    `;
  }

  // Ed25519 step
  if (steps.ed25519) {
    const e = steps.ed25519;
    html += `
      <div class="section">
        <div class="section-title">Ed25519 Signature</div>
        <div class="row">
          <span class="row-label">Verification</span>
          <span class="row-value">${e.ok ? '<span class="pill green">✓ Valid</span>' : '<span class="pill red">✗ Failed</span>'}</span>
        </div>
        <div class="row">
          <span class="row-label">Method</span>
          <span class="row-value"><span class="algo-chip">${esc(e.method || '—')}</span></span>
        </div>
        ${e.keyid ? `<div class="row"><span class="row-label">Key ID</span><span class="row-value" style="font-family:monospace;font-size:10.5px">${esc(e.keyid.slice(0,24))}…</span></div>` : ''}
        ${e.note  ? `<div style="font-size:11px;color:var(--muted);margin-top:4px">${esc(e.note)}</div>` : ''}
      </div>
    `;
  }

  // Rekor step
  if (steps.rekor) {
    const r = steps.rekor;
    html += `
      <div class="section">
        <div class="section-title">Rekor Transparency Log</div>
        <div class="row">
          <span class="row-label">Status</span>
          <span class="row-value">${r.ok ? '<span class="pill green">✓ Entry found</span>' : '<span class="pill red">✗ Error</span>'}</span>
        </div>
        ${r.ok ? `
          <div class="row"><span class="row-label">Log index</span><span class="row-value">#${Number(r.log_index)}</span></div>
          <div class="row"><span class="row-label">Anchored</span><span class="row-value" style="font-size:11px">${formatDate(r.integrated_at)}</span></div>
          <div style="margin-top:6px"><a class="ext-link" href="${esc(r.lookup_url)}" target="_blank">View on Sigstore ↗</a></div>
        ` : `<div style="color:var(--muted);font-size:11.5px;margin-top:4px">${esc(r.error || 'Unknown error')}</div>`}
      </div>
    `;
  }

  // RFC 3161 step
  if (steps.rfc3161) {
    const t = steps.rfc3161;
    html += `
      <div class="section">
        <div class="section-title">RFC 3161 Timestamp</div>
        <div class="row">
          <span class="row-label">TSR file</span>
          <span class="row-value">${t.ok ? '<span class="pill green">✓ Available</span>' : '<span class="pill grey">Not found</span>'}</span>
        </div>
        ${t.anchored_at ? `<div class="row"><span class="row-label">Anchored</span><span class="row-value" style="font-size:11px">${formatDate(t.anchored_at)}</span></div>` : ''}
        ${t.tsr_url ? `<div style="margin-top:6px"><a class="ext-link" href="${esc(t.tsr_url)}" target="_blank">Download .tsr ↗</a></div>` : ''}
      </div>
    `;
  }

  // SLH-DSA step (post-quantum, server-only)
  if (steps.slhdsa) {
    const q = steps.slhdsa;
    html += `
      <div class="section">
        <div class="section-title">SLH-DSA Signature <span class="algo-chip" style="vertical-align:middle">FIPS 205</span></div>
        <div class="row">
          <span class="row-label">Server result</span>
          <span class="row-value">${q.ok ? '<span class="pill green">✓ Valid</span>' : '<span class="pill red">✗ Failed</span>'}</span>
        </div>
        ${q.param ? `<div class="row"><span class="row-label">Param set</span><span class="row-value"><span class="algo-chip">${esc(q.param)}</span></span></div>` : ''}
        ${q.signed_at ? `<div class="row"><span class="row-label">Signed</span><span class="row-value" style="font-size:11px">${formatDate(q.signed_at)}</span></div>` : ''}
        <div style="margin-top:6px;font-size:11px;color:var(--muted)">${esc(q.note || '')}</div>
      </div>
    `;
  }

  // ECDSA step
  if (steps.ecdsa) {
    const ec = steps.ecdsa;
    html += `
      <div class="section">
        <div class="section-title">ECDSA P-256 Signature</div>
        <div class="row">
          <span class="row-label">Verification</span>
          <span class="row-value">${ec.ok ? '<span class="pill green">✓ Valid</span>' : '<span class="pill red">✗ Failed</span>'}</span>
        </div>
        <div class="row">
          <span class="row-label">Method</span>
          <span class="row-value"><span class="algo-chip">${esc(ec.method === 'dsse' ? 'DSSE / WebCrypto' : 'server-reported')}</span></span>
        </div>
        ${ec.note ? `<div style="font-size:11px;color:var(--muted);margin-top:4px">${esc(ec.note)}</div>` : ''}
      </div>
    `;
  }

  // Features
  if (rest?.plugin?.features) {
    html += renderFeaturesGrid(rest.plugin.features);
  }

  html += `</div>`;

  // Action buttons (context-menu popup has no native close UI on some platforms)
  html += `
    <div class="btn-row">
      <button class="btn ghost" id="btnClose">✕ Close</button>
      <button class="btn primary" id="btnCopyReport">⎘ Copy JSON</button>
    </div>
  `;

  app.innerHTML = html;

  document.getElementById('btnClose')?.addEventListener('click', () => window.close());
  document.getElementById('btnCopyReport')?.addEventListener('click', () => {
    copyToClipboard(JSON.stringify({ url: pageUrl, report }, null, 2));
  });
}

// ── Rekor async panel ─────────────────────────────────────────────────────────

async function loadRekorPanel(logIndex, panelId) {
  const panel = document.getElementById(panelId);
  if (!panel) return;

  panel.innerHTML = '<div class="rekor-panel rekor-loading">Fetching Rekor entry…</div>';

  try {
    const result = await new Promise((resolve, reject) => {
      chrome.runtime.sendMessage(
        { type: 'REKOR_LOOKUP', logIndex },
        (resp) => resp?.ok ? resolve(resp.data) : reject(new Error(resp?.error || 'Failed'))
      );
    });

    panel.innerHTML = `
      <div class="rekor-panel">
        <div style="display:flex;align-items:center;justify-content:space-between">
          <span>Log index <strong>#${result.log_index}</strong></span>
          <span class="pill green" style="font-size:10px">Confirmed</span>
        </div>
        <div style="margin-top:5px;color:var(--muted);font-size:11px">Anchored: ${formatDate(result.integrated_at)}</div>
        <div style="margin-top:5px"><a class="ext-link" href="${esc(result.lookup_url)}" target="_blank">View on Sigstore ↗</a></div>
      </div>
    `;
  } catch (err) {
    panel.innerHTML = `<div class="rekor-panel" style="color:var(--muted);font-size:11.5px">Rekor check failed: ${esc(err.message)}</div>`;
  }
}

// ── Canary Token Decode Result ────────────────────────────────────────────────

function renderCanaryResult(result, tabId) {
  if (!result.found && !result.error) {
    app.innerHTML = `
      <div class="empty-state">
        <div class="icon">🕵️</div>
        <div class="title">No canary token found</div>
        <div style="font-size:12px;margin-top:4px">
          No zero-width canary characters were detected in the selected text.<br>
          Try selecting the full article body and try again.
        </div>
      </div>
      <div class="btn-row"><button class="btn ghost" id="btnClose">✕ Close</button></div>
    `;
    document.getElementById('btnClose')?.addEventListener('click', () => window.close());
    return;
  }

  const coverageColor = result.coverage_pct >= 100 ? 'green' : result.coverage_pct > 50 ? 'yellow' : 'grey';

  app.innerHTML = `
    <div class="status-banner">
      <div class="status-icon ${result.found ? 'green' : 'yellow'}">
        ${result.found ? '🐦' : '?'}
      </div>
      <div>
        <div class="status-label ${result.found ? 'green' : 'yellow'}">
          ${result.found ? 'Canary Token Decoded' : 'Partial Signal'}
        </div>
        <div class="status-sub">Channel 1 — Zero-width characters</div>
      </div>
    </div>
    <div class="body">
      ${result.error ? `<div class="section"><div class="issue" style="color:var(--muted)">${esc(result.error)}</div></div>` : ''}

      ${result.found ? `
        <div class="section">
          <div class="section-title">Decoded Payload</div>
          <div class="row">
            <span class="row-label">Post ID</span>
            <span class="row-value" style="font-family:monospace">#${parseInt(result.post_id, 10)}</span>
          </div>
          <div class="row">
            <span class="row-label">Stamped</span>
            <span class="row-value" style="font-size:11px">${formatDate(result.timestamp_iso)}</span>
          </div>
          <div class="row">
            <span class="row-label">Payload version</span>
            <span class="row-value"><span class="algo-chip">v${parseInt(result.payload_version, 10)}</span></span>
          </div>
          <div class="row">
            <span class="row-label">MAC</span>
            <span class="row-value" style="font-family:monospace;font-size:10.5px">${esc(result.mac_hex)}</span>
          </div>
          <div class="row">
            <span class="row-label">MAC verified</span>
            <span class="row-value"><span class="pill grey">Server-side only</span></span>
          </div>
        </div>
      ` : ''}

      <div class="section">
        <div class="section-title">Signal Quality</div>
        <div class="row">
          <span class="row-label">Bits detected</span>
          <span class="row-value">${parseInt(result.bits_found, 10)} / ${parseInt(result.bits_needed, 10)} needed</span>
        </div>
        <div class="row">
          <span class="row-label">Coverage</span>
          <span class="row-value"><span class="pill ${coverageColor}">${result.coverage_pct}%</span></span>
        </div>
      </div>

      <div class="section">
        <div style="font-size:11.5px;color:var(--muted);line-height:1.5">
          The HMAC-SHA256 integrity check requires the site's secret key and can
          only be verified server-side. Post ID and timestamp are always readable.
          <br><br>
          Channels 2–14 (spaces, apostrophes, synonyms, etc.) are key-derived and
          can only be decoded by the site owner.
        </div>
      </div>
    </div>
    <div class="btn-row"><button class="btn ghost" id="btnClose">✕ Close</button></div>
  `;

  document.getElementById('btnClose')?.addEventListener('click', () => window.close());
}

// ── Verification History Panel ────────────────────────────────────────────────

async function renderHistoryPanel(origin, tabId, currentUrl) {
  app.innerHTML = `
    <div style="padding:24px 16px;text-align:center;color:var(--muted)">
      <div class="spinner" style="margin:0 auto 10px"></div>
      <div style="font-size:12px">Loading history…</div>
    </div>
  `;

  const result = await new Promise(resolve =>
    chrome.runtime.sendMessage({ type: 'GET_HISTORY', origin }, resolve)
  );

  const log = result?.log || [];

  const stateLabel = { green: '✓ Verified', yellow: '◐ Detected', red: '✗ Failed', grey: '— Unknown' };
  const stateClass = { green: 'green', yellow: 'yellow', red: 'red', grey: 'grey' };

  let rows = '';
  if (log.length === 0) {
    rows = `<div style="padding:16px;text-align:center;color:var(--muted);font-size:12px">No visits recorded for ${esc(origin)} yet.</div>`;
  } else {
    for (const entry of log) {
      const cls   = stateClass[entry.state] || 'grey';
      const label = stateLabel[entry.state] || '—';
      const path  = (() => { try { return new URL(entry.url).pathname; } catch (_) { return entry.url; } })();
      rows += `
        <div class="row" style="align-items:flex-start;padding:6px 0">
          <div style="flex:1;min-width:0">
            <div style="font-size:11.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--text)" title="${esc(entry.url)}">${esc(path)}</div>
            <div style="font-size:10.5px;color:var(--muted);margin-top:2px">${formatDate(new Date(entry.ts).toISOString())} · ${entry.tier || '?'}</div>
          </div>
          <span class="pill ${cls}" style="flex-shrink:0;margin-left:8px">${label}</span>
        </div>
      `;
    }
  }

  app.innerHTML = `
    <div class="status-banner" style="padding:10px 16px">
      <div style="flex:1">
        <div class="status-label grey">Visit History</div>
        <div class="status-sub" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(origin)}</div>
      </div>
      <button class="btn ghost" id="btnClearHistory" style="flex:0;padding:4px 10px;font-size:11px">Clear</button>
    </div>
    <div class="body" style="max-height:340px;overflow-y:auto">
      <div class="section">${rows}</div>
    </div>
    <div class="btn-row">
      <button class="btn ghost" id="btnBackFromHistory">← Back</button>
    </div>
  `;

  document.getElementById('btnBackFromHistory')?.addEventListener('click', async () => {
    const stored = await requestTabState(tabId);
    renderState(stored, tabId, currentUrl);
  });

  document.getElementById('btnClearHistory')?.addEventListener('click', async () => {
    await new Promise(resolve =>
      chrome.runtime.sendMessage({ type: 'CLEAR_HISTORY', origin }, resolve)
    );
    await renderHistoryPanel(origin, tabId, currentUrl);
  });
}

// ── Shared helpers ────────────────────────────────────────────────────────────

function renderFeaturesGrid(feats) {
  const items = [
    { key: 'hashing',  label: 'Hash' },
    { key: 'ed25519',  label: 'Ed25519' },
    { key: 'slhdsa',   label: 'SLH-DSA' },
    { key: 'ecdsa',    label: 'ECDSA' },
    { key: 'rekor',    label: 'Rekor' },
    { key: 'rfc3161',  label: 'RFC 3161' },
    { key: 'jsonld',   label: 'JSON-LD' },
    { key: 'dane',     label: 'DANE' },
    { key: 'canary',   label: 'Canary' },
  ];

  const cells = items.map(({ key, label }) => {
    const active = !!feats[key];
    return `
      <div class="feature-cell ${active ? 'active' : 'passive'}">
        <div class="dot"></div>
        <div class="name">${label}</div>
      </div>
    `;
  }).join('');

  return `
    <div class="section">
      <div class="section-title">Active Features</div>
      <div class="feature-grid">${cells}</div>
    </div>
  `;
}

function getStatusInfo(state) {
  const map = {
    green:  { icon: '✓', label: 'Verified',  sub: (d) => `Hash + ${countSigs(d)} signature(s) confirmed` },
    yellow: { icon: '◐', label: 'Detected',  sub: (d) => 'ArchivioMD present · partial data' },
    red:    { icon: '✗', label: 'Failed',    sub: (d) => 'Verification check failed' },
    grey:   { icon: '—', label: 'Unknown',   sub: () => '' },
    loading:{ icon: '…', label: 'Checking…', sub: () => '' },
  };
  return map[state] || map.grey;
}

function countSigs(data) {
  let n = 0;
  if (data?.ed25519?.verified)  n++;
  if (data?.slhdsa?.verified)   n++;
  if (data?.ecdsa?.verified)    n++;
  return n;
}

function renderLoading(msg = 'Loading…') {
  app.innerHTML = `
    <div style="padding:36px 16px;text-align:center;color:var(--muted)">
      <div class="spinner" style="margin:0 auto 10px"></div>
      <div style="font-size:12.5px">${esc(msg)}</div>
    </div>
  `;
}

function renderError(msg) {
  app.innerHTML = `
    <div class="empty-state">
      <div class="icon">⚠️</div>
      <div class="title">Error</div>
      <div style="font-size:12px;margin-top:4px">${esc(msg)}</div>
    </div>
  `;
}

async function requestTabState(tabId) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(
      { type: 'GET_TAB_STATE', tabId },
      (resp) => resolve(resp || { state: 'grey', data: null })
    );
  });
}

function formatDate(dateStr) {
  if (!dateStr) return '—';
  try {
    const d = new Date(dateStr);
    return d.toLocaleString(undefined, {
      year: 'numeric', month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit',
    });
  } catch (_) {
    return String(dateStr);
  }
}

function truncateUrl(url, maxLen) {
  if (!url) return '—';
  try {
    const u = new URL(url);
    const display = u.hostname + u.pathname;
    return display.length > maxLen ? display.slice(0, maxLen) + '…' : display;
  } catch (_) {
    return url.slice(0, maxLen);
  }
}

function esc(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function copyToClipboard(text) {
  navigator.clipboard.writeText(text).catch(() => {
    // Fallback for older browsers
    const el = document.createElement('textarea');
    el.value = text;
    document.body.appendChild(el);
    el.select();
    document.execCommand('copy');
    document.body.removeChild(el);
  });
}
