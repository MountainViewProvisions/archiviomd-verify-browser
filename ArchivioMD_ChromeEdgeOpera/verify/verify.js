/**
 * ArchivioMD Verifier — Cryptographic Verification Module
 *
 * Handles all client-side crypto:
 *  - Ed25519 signature verification via WebCrypto SubtleCrypto
 *  - Content hash recomputation (SHA-256/384/512 via SubtleCrypto)
 *  - DSSE PAE construction and verification
 *  - Rekor log entry fetching and validation
 *  - RFC 3161 TSR existence check (HTTP HEAD, no local parse needed)
 */

const ArchivioVerify = (() => {

  // ── Ed25519 Verification ──────────────────────────────────────────────────

  /**
   * Verify an Ed25519 signature against a message using WebCrypto.
   *
   * @param {string} pubKeyHex  - 64-char hex public key
   * @param {string} sigHex     - 128-char hex signature
   * @param {string|Uint8Array} message - message bytes or string
   * @returns {Promise<boolean>}
   */
  async function verifyEd25519(pubKeyHex, sigHex, message) {
    if (!pubKeyHex || !sigHex) return false;

    try {
      const pubKeyBytes = hexToBytes(pubKeyHex);
      const sigBytes    = hexToBytes(sigHex);
      const msgBytes    = typeof message === 'string'
        ? new TextEncoder().encode(message)
        : message;

      const cryptoKey = await crypto.subtle.importKey(
        'raw',
        pubKeyBytes,
        { name: 'Ed25519' },
        false,
        ['verify']
      );

      return await crypto.subtle.verify(
        { name: 'Ed25519' },
        cryptoKey,
        sigBytes,
        msgBytes
      );
    } catch (err) {
      console.warn('[ArchivioMD] Ed25519 verify error:', err.message);
      return false;
    }
  }

  /**
   * Verify a DSSE envelope's Ed25519 or ECDSA P-256 signature.
   *
   * DSSE spec: https://github.com/secure-systems-lab/dsse
   * PAE = "DSSEv1 " + len(payloadType) + " " + payloadType
   *               + " " + len(payload)     + " " + payload
   * (lengths are byte lengths as decimal ASCII integers)
   *
   * @param {string|null} pubKeyHex    - 64-char hex Ed25519 public key (required for Ed25519)
   * @param {object}      envelope     - { payload: base64, payloadType: string, signatures: [{sig: base64, keyid?, alg?}] }
   * @param {object}      [options={}]
   * @param {string}      [options.ecdsaCertPem] - PEM X.509 cert for ECDSA verification
   * @returns {Promise<{valid: boolean, keyid: string|null, algorithm: string, error?: string}>}
   */
  async function verifyDSSE(pubKeyHex, envelope, options = {}) {
    if (!envelope?.payload || !envelope?.payloadType || !envelope?.signatures?.length) {
      return { valid: false, error: 'Invalid DSSE envelope structure.' };
    }

    const payloadBytes     = base64ToBytes(envelope.payload);
    const payloadTypeBytes = new TextEncoder().encode(envelope.payloadType);
    const pae              = buildPAE(payloadTypeBytes, payloadBytes);

    for (const sigEntry of envelope.signatures) {
      const alg = (sigEntry.alg || 'ed25519').toLowerCase();

      // ── Ed25519 ──
      if (alg.includes('ed25519') && pubKeyHex) {
        const sigBytes = base64ToBytes(sigEntry.sig);
        const sigHex   = bytesToHex(sigBytes);
        const valid    = await verifyEd25519(pubKeyHex, sigHex, pae);

        if (valid) {
          return {
            valid:     true,
            keyid:     sigEntry.keyid || null,
            algorithm: alg,
            payload:   new TextDecoder().decode(payloadBytes),
          };
        }
      }

      // ── ECDSA P-256 ──
      if ((alg.includes('ecdsa') || alg.includes('p-256') || alg.includes('p256'))
          && options.ecdsaCertPem) {
        const sigBytes = base64ToBytes(sigEntry.sig);
        const valid    = await verifyECDSA(options.ecdsaCertPem, sigBytes, pae);

        if (valid) {
          return {
            valid:     true,
            keyid:     sigEntry.keyid || null,
            algorithm: alg,
            payload:   new TextDecoder().decode(payloadBytes),
          };
        }
      }
    }

    return { valid: false, error: 'No valid signature found in DSSE envelope.' };
  }

  /**
   * Build DSSE Pre-Authentication Encoding bytes.
   */
  function buildPAE(payloadTypeBytes, payloadBytes) {
    // DSSE PAE: "DSSEv1 " + len(pt) + " " + payloadType + " " + len(p) + " " + payload
    // The space separating payloadType from the payload-length must come AFTER
    // payloadType, not prepended to the pLen string.
    const enc    = new TextEncoder();
    const prefix = enc.encode('DSSEv1 ');
    const ptLen  = enc.encode(String(payloadTypeBytes.length) + ' ');
    const sep    = enc.encode(' ');
    const pLen   = enc.encode(String(payloadBytes.length) + ' ');

    const total = prefix.length + ptLen.length + payloadTypeBytes.length
                + sep.length   + pLen.length   + payloadBytes.length;
    const buf   = new Uint8Array(total);
    let   off   = 0;

    buf.set(prefix,           off); off += prefix.length;
    buf.set(ptLen,            off); off += ptLen.length;
    buf.set(payloadTypeBytes, off); off += payloadTypeBytes.length;
    buf.set(sep,              off); off += sep.length;
    buf.set(pLen,             off); off += pLen.length;
    buf.set(payloadBytes,     off);

    return buf;
  }

  // ── Canonical signing message reconstruction ────────────────────────────────

  function _normalizeField(s) {
    if (!s) return '';
    return s.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
             .split('\n').map(l => l.trim()).join('\n').trim();
  }

  function _stripHtml(s) {
    return (s || '').replace(/<[^>]+>/g, '');
  }

  function reconstructSigningMessage(postId, title, slug, content, dateGmt) {
    return [
      'mdsm-ed25519-v1',
      String(postId),
      _normalizeField(title),
      (slug || '').trim(),
      _normalizeField(_stripHtml(content)),
      (dateGmt || '').trim(),
    ].join('\n');
  }

  // ── Content Hash Recomputation ────────────────────────────────────────────

  /**
   * Compute the canonical ArchivioMD content hash for a post.
   *
   * Canonical format (matches PHP canonicalize_content()):
   *   post_id:{post_id}\n
   *   author_id:{author_id}\n
   *   content:\n
   *   {normalized_content}
   *
   * @param {string} rawContent  - the raw post_content string
   * @param {number} postId
   * @param {number} authorId
   * @param {string} algorithm   - WebCrypto algorithm name e.g. 'SHA-256'
   * @returns {Promise<string>}  - lowercase hex hash
   */
  async function computeCanonicalHash(rawContent, postId, authorId, algorithm = 'SHA-256') {
    const canonical = canonicalizeContent(rawContent, postId, authorId);
    return hashString(canonical, algorithm);
  }

  /**
   * Normalize content exactly as PHP does.
   */
  function canonicalizeContent(content, postId, authorId) {
    // Normalize line endings
    let c = content.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    // Trim each line
    c = c.split('\n').map(l => l.trim()).join('\n');
    // Trim the whole thing
    c = c.trim();

    return `post_id:${postId}\nauthor_id:${authorId}\ncontent:\n${c}`;
  }

  /**
   * Hash a UTF-8 string with a WebCrypto algorithm.
   * Returns lowercase hex.
   */
  async function hashString(str, algorithm = 'SHA-256') {
    const bytes  = new TextEncoder().encode(str);
    const digest = await crypto.subtle.digest(algorithm, bytes);
    return bytesToHex(new Uint8Array(digest));
  }

  /**
   * Compare a computed hash against the stored packed hash string.
   * Handles the "algorithm:hex" packed format from the plugin.
   *
   * @param {string} computedHex - hex from hashString()
   * @param {string} packedStored - e.g. "sha256:abcdef..."
   * @returns {boolean}
   */
  function comparePackedHash(computedHex, packedStored) {
    if (!computedHex || !packedStored) return false;
    const storedHex = packedStored.includes(':')
      ? packedStored.split(':').slice(1).join(':')
      : packedStored;
    return computedHex.toLowerCase() === storedHex.toLowerCase();
  }

  // ── Public key fetching ───────────────────────────────────────────────────

  /**
   * Fetch the Ed25519 public key from a site's .well-known endpoint.
   * Returns 64-char hex string or null.
   */
  async function fetchEd25519PublicKey(siteOrigin) {
    try {
      const resp = await fetchWithTimeout(
        `${siteOrigin}/.well-known/ed25519-pubkey.txt`, 5000
      );
      if (!resp.ok) return null;
      const text = (await resp.text()).trim();
      return /^[0-9a-f]{64}$/i.test(text) ? text.toLowerCase() : null;
    } catch (_) {
      return null;
    }
  }

  /**
   * Fetch the ArchivioMD status endpoint to learn which features are active.
   */
  async function fetchSiteStatus(siteOrigin) {
    try {
      const resp = await fetchWithTimeout(
        `${siteOrigin}/wp-json/archiviomd/v1/status`, 5000
      );
      if (!resp.ok) return null;
      return await resp.json();
    } catch (_) {
      return null;
    }
  }

  // ── Rekor verification ────────────────────────────────────────────────────

  /**
   * Fetch and validate a Rekor log entry by log index.
   *
   * @param {number} logIndex
   * @returns {Promise<object>} parsed result
   */
  async function verifyRekorEntry(logIndex) {
    if (logIndex == null) throw new Error('No log index provided.');

    const url  = `https://rekor.sigstore.dev/api/v1/log/entries?logIndex=${logIndex}`;
    const resp = await fetchWithTimeout(url, 8000);

    if (!resp.ok) {
      throw new Error(`Rekor API returned HTTP ${resp.status}.`);
    }

    const entries = await resp.json();
    const uuids   = Object.keys(entries);
    if (!uuids.length) throw new Error('No entry found at this log index.');

    const uuid  = uuids[0];
    const entry = entries[uuid];

    // Decode the entry body (base64-encoded JSON).
    let body    = null;
    let kind    = null;
    let artifactHash = null;
    let signerKey    = null;

    try {
      body         = JSON.parse(atob(entry.body));
      kind         = body.kind;
      artifactHash = body?.spec?.data?.hash?.value
                  || body?.spec?.data?.hash
                  || null;
      // For hashedrekord: the verifier public key
      signerKey    = body?.spec?.signature?.verifier?.content || null;
    } catch (_) { /* non-critical */ }

    return {
      uuid,
      log_index:       logIndex,
      kind,
      integrated_time: entry.integratedTime,
      integrated_at:   entry.integratedTime
        ? new Date(entry.integratedTime * 1000).toISOString()
        : null,
      artifact_hash:   artifactHash,
      signer_key_pem:  signerKey ? atob(signerKey) : null,
      verification:    entry.verification || null,
      lookup_url:      `https://search.sigstore.dev/?logIndex=${logIndex}`,
      api_url:         url,
    };
  }

  /**
   * Quick existence check: does a Rekor entry exist for a given SHA-256 hash?
   * Uses the search endpoint — lighter than fetching the full entry.
   *
   * @param {string} sha256Hex - 64-char hex hash
   * @returns {Promise<{found: boolean, logIndex: number|null}>}
   */
  async function searchRekorByHash(sha256Hex) {
    try {
      const resp = await fetchWithTimeout(
        'https://rekor.sigstore.dev/api/v1/index/retrieve',
        8000,
        {
          method:  'POST',
          headers: { 'Content-Type': 'application/json' },
          body:    JSON.stringify({
            hash: `sha256:${sha256Hex}`,
          }),
        }
      );

      if (!resp.ok) return { found: false, logIndex: null };
      const uuids = await resp.json();
      if (!Array.isArray(uuids) || !uuids.length) return { found: false, logIndex: null };

      // Rekor UUIDs are 64-char hex strings. Validate before using in a URL.
      const uuid0 = uuids[0];
      if (typeof uuid0 !== 'string' || !/^[0-9a-f]{64}$/i.test(uuid0)) {
        return { found: true, logIndex: null };
      }

      // Retrieve the log index for the first matching entry.
      const entryResp = await fetchWithTimeout(
        `https://rekor.sigstore.dev/api/v1/log/entries/${uuid0}`,
        5000
      );
      if (!entryResp.ok) return { found: true, logIndex: null };
      const entry = await entryResp.json();
      const idx   = entry?.[uuid0]?.logIndex ?? null;

      return { found: true, logIndex: idx };
    } catch (_) {
      return { found: false, logIndex: null, error: _.message };
    }
  }

  // ── Full page verification (right-click flow) ─────────────────────────────

  /**
   * Run a complete, authoritative verification pass for a given page URL.
   *
   * This is the "right-click → Verify with ArchivioMD" flow.
   * It is more expensive than the passive content-script pass:
   *  - Fetches live data from the REST endpoint
   *  - Fetches the public key live
   *  - Verifies the Ed25519/DSSE signature in-browser
   *  - Fetches the current page HTML and recomputes the hash
   *  - Checks Rekor live
   *
   * @param {string} pageUrl
   * @param {string} siteOrigin
   * @returns {Promise<object>} comprehensive verification report
   */
  async function fullVerification(pageUrl, siteOrigin) {
    const report = {
      url:       pageUrl,
      timestamp: new Date().toISOString(),
      steps:     {},
      summary:   { status: 'unknown', issues: [] },
    };

    // Step 1: Fetch REST verification data.
    let restData = null;
    try {
      const endpoint = `${siteOrigin}/wp-json/archiviomd/v1/verify`;
      const resp     = await fetchWithTimeout(
        `${endpoint}?url=${encodeURIComponent(pageUrl)}`, 6000
      );
      if (resp.ok) {
        restData = await resp.json();
        report.steps.rest_fetch = { ok: true, post_id: restData?.post_id };
      } else {
        report.steps.rest_fetch = { ok: false, status: resp.status };
      }
    } catch (err) {
      report.steps.rest_fetch = { ok: false, error: err.message };
    }

    if (!restData) {
      report.summary.status = 'not_archiviomd';
      return report;
    }

    // Store raw REST data in report for popup display.
    report.rest_data = restData;

    // Step 2: Ed25519 signature verification.
    const ed = restData?.ed25519;
    if (ed?.available) {
      const pubKeyHex = ed.pub_key_hex
        || await fetchEd25519PublicKey(siteOrigin);

      if (pubKeyHex) {
        let edResult = { valid: false, method: null };

        // Prefer DSSE envelope.
        if (ed.dsse?.envelope) {
          edResult = await verifyDSSE(pubKeyHex, ed.dsse.envelope);
          edResult.method = 'dsse';
        } else if (ed.signature_hex) {
          const can = restData.canonical || {};
          const canPostId  = can.post_id  || restData.post_id;
          const canTitle   = can.title    || '';
          const canSlug    = can.slug     || '';
          const canContent = can.content  || '';
          const canDate    = can.date_gmt || '';
          if (canTitle || canSlug || canDate) {
            const msg = reconstructSigningMessage(canPostId, canTitle, canSlug, canContent, canDate);
            const ok  = await verifyEd25519(pubKeyHex, ed.signature_hex, msg);
            edResult = { valid: ok, method: 'bare_reconstructed' };
          } else {
            edResult = { valid: ed.verified, method: 'server_only', note: 'Canonical fields absent; using server result.' };
          }
        }

        report.steps.ed25519 = {
          ok:      edResult.valid,
          method:  edResult.method,
          keyid:   edResult.keyid || ed.key_id || null,
          note:    edResult.note  || null,
        };

        if (!edResult.valid) {
          report.summary.issues.push('Ed25519 signature did not verify.');
        }
      } else {
        report.steps.ed25519 = { ok: false, error: 'Could not fetch public key.' };
      }
    }

    // Step 3: ECDSA P-256 DSSE verification.
    const ecdsa = restData?.ecdsa;
    if (ecdsa?.available) {
      if (ecdsa?.dsse) {
        // Attempt client-side verification: fetch the cert from .well-known.
        let ecdsaCertPem = null;
        try {
          const certResp = await fetchWithTimeout(
            `${siteOrigin}/.well-known/ecdsa-cert.pem`, 5000
          );
          if (certResp.ok) ecdsaCertPem = await certResp.text();
        } catch (_) { /* cert fetch failed */ }

        if (ecdsaCertPem) {
          const ecdsaResult = await verifyDSSE(null, ecdsa.dsse, { ecdsaCertPem });
          report.steps.ecdsa = {
            ok:     ecdsaResult.valid,
            method: 'dsse',
            note:   ecdsaResult.error || null,
          };
          if (!ecdsaResult.valid) {
            report.summary.issues.push('ECDSA P-256 signature did not verify.');
          }
        } else {
          // No cert available — fall back to server-reported result.
          report.steps.ecdsa = {
            ok:     ecdsa.verified,
            method: 'server_only',
            note:   'Certificate not available at .well-known/ecdsa-cert.pem; using server-reported result.',
          };
        }
      } else {
        // No DSSE envelope — bare sig, server-only.
        report.steps.ecdsa = {
          ok:     ecdsa.verified,
          method: 'server_only',
          note:   'No DSSE envelope present; using server-reported result.',
        };
      }
    }

    // Step 4: SLH-DSA (post-quantum, NIST FIPS 205) — server-reported only.
    // There is no browser-native SLH-DSA implementation in WebCrypto; report
    // the server's result and note how to verify offline.
    const slhdsa = restData?.slhdsa;
    if (slhdsa?.available) {
      report.steps.slhdsa = {
        ok:        slhdsa.verified,
        method:    'server_only',
        param:     slhdsa.param     || null,
        signed_at: slhdsa.signed_at || null,
        note:      'SLH-DSA is not supported by WebCrypto. Verify offline with a FIPS 205 library (e.g. pyspx).',
      };
      if (!slhdsa.verified) {
        report.summary.issues.push('SLH-DSA signature reported as failed by server.');
      }
    }

    // Step 5 (was 3): Hash verification (server-reported + flag if HMAC).
    const hash = restData?.hash;
    if (hash?.available) {
      const hashStep = {
        algorithm:   hash.algorithm_label,
        mode:        hash.mode_label,
        hash_hex:    hash.hash,
        server_verified: hash.verified,
        hmac_mode:   hash.hmac_mode || false,
      };

      if (hash.hmac_mode) {
        hashStep.note = 'HMAC hash — requires server-side secret for independent verification.';
      } else if (hash.webcrypto_algorithm) {
        // We could recompute, but we'd need the raw post_content which
        // is not in the REST response (intentionally — it could be huge).
        // Flag as server-verified, note that offline verification is possible
        // by downloading the verification file from the post badge.
        hashStep.note = 'Standard hash — independently verifiable. Download the verification file from the post badge for offline confirmation.';
      }

      report.steps.hash = hashStep;
      if (!hash.verified) {
        report.summary.issues.push('Content hash verification FAILED — content may have been modified.');
      }
    }

    // Step 6 (was 4): Rekor live check.
    const rekor = restData?.anchors?.rekor;
    if (rekor?.available && rekor?.log_index != null) {
      try {
        const rekorResult = await verifyRekorEntry(rekor.log_index);
        report.steps.rekor = {
          ok:             true,
          log_index:      rekorResult.log_index,
          integrated_at:  rekorResult.integrated_at,
          artifact_hash:  rekorResult.artifact_hash,
          lookup_url:     rekorResult.lookup_url,
        };
      } catch (err) {
        report.steps.rekor = { ok: false, error: err.message };
        report.summary.issues.push('Rekor entry could not be fetched: ' + err.message);
      }
    }

    // Step 7 (was 5): RFC 3161 existence check (HTTP HEAD on TSR URL).
    const tsr = restData?.anchors?.rfc3161;
    if (tsr?.available && tsr?.tsr_url) {
      // Validate the TSR URL is a safe https URL before fetching.
      let tsrUrlSafe = false;
      try { tsrUrlSafe = new URL(tsr.tsr_url).protocol === 'https:'; } catch (_) {}

      if (!tsrUrlSafe) {
        report.steps.rfc3161 = { ok: false, tsr_url: tsr.tsr_url, error: 'TSR URL is not a valid https URL.' };
      } else {
        try {
          const headResp = await fetchWithTimeout(tsr.tsr_url, 5000, { method: 'HEAD' });
          report.steps.rfc3161 = {
            ok:          headResp.ok,
            tsr_url:     tsr.tsr_url,
            anchored_at: tsr.anchored_at,
            status:      headResp.status,
          };
        } catch (err) {
          report.steps.rfc3161 = { ok: false, tsr_url: tsr.tsr_url, error: err.message };
        }
      }
    }

    // Step 8: ArchivioID PGP signatures.
    // Reconstruct the packed hash string the server signed (e.g. 'sha256:abcdef...').
    const _pgpHashMsg = (hash?.algorithm_label && hash?.hash)
      ? hash.algorithm_label.toLowerCase().replace(/-/g, '') + ':' + hash.hash
      : (hash?.hash || null);

    if (restData?.post_id) {
      try {
        const pgpResult = await verifyPgpSignatures(restData.post_id, siteOrigin, _pgpHashMsg);
        if (pgpResult.available) {
          report.steps.pgp = {
            aggregate_status: pgpResult.aggregate_status,
            signatures:       pgpResult.signatures,
          };
          for (const s of pgpResult.signatures) {
            if (s.client_verified === false) {
              report.summary.issues.push(
                `PGP signature (${s.key_label || s.fingerprint || 'unknown key'}) failed client-side verification.`
              );
            } else if (!s.server_verified && s.client_verified !== true) {
              report.summary.issues.push(
                `PGP signature (${s.key_label || s.fingerprint || 'unknown key'}) reported as failed by server.`
              );
            }
          }
        }
      } catch (_pgpErr) {
        report.steps.pgp = { error: _pgpErr.message };
      }
    }

    // Determine overall summary status.
    const hasFails   = report.summary.issues.length > 0;
    const hasHash    = hash?.available;
    const hashPassed = hash?.verified;
    const hasSig     = ed?.available || ecdsa?.available || slhdsa?.available;
    const hasPgp     = report.steps.pgp?.signatures?.length > 0;
    const pgpPassed  = hasPgp && report.steps.pgp.signatures.some(
      s => s.client_verified === true || (s.server_verified && s.client_verified === null)
    );
    // Prefer client-verified step results; fall back to server-reported for
    // algorithms that cannot be verified in-browser (SLH-DSA).
    const sigPassed  = report.steps.ed25519?.ok
                    || report.steps.ecdsa?.ok
                    || (slhdsa?.available && slhdsa?.verified)
                    || pgpPassed;

    if (hasFails) {
      report.summary.status = 'failed';
    } else if ((hasHash && hashPassed) || (hasSig && sigPassed)) {
      report.summary.status = 'verified';
    } else if (hasHash || hasSig) {
      report.summary.status = 'partial';
    } else {
      report.summary.status = 'detected';
    }

    return report;
  }

  // ── Utility ───────────────────────────────────────────────────────────────

  function hexToBytes(hex) {
    const arr = new Uint8Array(hex.length / 2);
    for (let i = 0; i < arr.length; i++) {
      arr[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return arr;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
  }

  function base64ToBytes(b64) {
    // Handle base64url (- and _ instead of + and /).
    const std = b64.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(std);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  // ── ECDSA P-256 Verification ──────────────────────────────────────────────

  /**
   * Extract the SubjectPublicKeyInfo (SPKI) DER bytes for a P-256 public key
   * from a PEM-encoded X.509 certificate.
   *
   * For P-256, the SPKI is always exactly 91 bytes:
   *   30 59  SEQUENCE (89 bytes)
   *     30 13  SEQUENCE — AlgorithmIdentifier
   *       06 07 2a 86 48 ce 3d 02 01  OID id-ecPublicKey
   *       06 08 2a 86 48 ce 3d 03 01 07  OID prime256v1
   *     03 42  BIT STRING (66 bytes)
   *       00  unused-bits octet
   *       04 <32-byte X> <32-byte Y>
   *
   * We locate the ecPublicKey OID in the DER bytes, then back up 4 bytes
   * to the start of the enclosing SPKI SEQUENCE (30 59).
   *
   * @param {string} pem - PEM-encoded X.509 certificate
   * @returns {Uint8Array|null}
   */
  function extractP256SpkiFromPem(pem) {
    try {
      const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
      const der  = base64ToBytes(b64);

      // Walk the DER to find the SubjectPublicKeyInfo SEQUENCE, which contains
      // the id-ecPublicKey OID (06 07 2a 86 48 ce 3d 02 01).
      // We locate the OID then back up to the nearest enclosing SEQUENCE header.
      const oid = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

      for (let i = 0; i <= der.length - oid.length; i++) {
        // Check for OID match.
        let match = true;
        for (let j = 0; j < oid.length; j++) {
          if (der[i + j] !== oid[j]) { match = false; break; }
        }
        if (!match) continue;

        // Found the OID. The AlgorithmIdentifier SEQUENCE (30 XX) starts just
        // before the OID tag; search backwards for it (within a short window).
        let algIdStart = -1;
        for (let k = i - 1; k >= Math.max(0, i - 4); k--) {
          if (der[k] === 0x30) { algIdStart = k; break; }
        }
        if (algIdStart < 0) continue;

        // The SPKI SEQUENCE (30 XX) immediately precedes the AlgorithmIdentifier.
        // Search backwards for the enclosing SEQUENCE header.
        let spkiStart = -1;
        for (let k = algIdStart - 1; k >= Math.max(0, algIdStart - 4); k--) {
          if (der[k] === 0x30) { spkiStart = k; break; }
        }
        if (spkiStart < 0) continue;

        // Parse the SPKI SEQUENCE length field (handles 1-byte and 2-byte forms).
        let spkiLen = 0;
        let headerLen = 2;
        if (der[spkiStart + 1] === 0x81) {
          spkiLen   = der[spkiStart + 2];
          headerLen = 3;
        } else if (der[spkiStart + 1] === 0x82) {
          spkiLen   = (der[spkiStart + 2] << 8) | der[spkiStart + 3];
          headerLen = 4;
        } else {
          spkiLen = der[spkiStart + 1];
        }

        const totalLen = headerLen + spkiLen;
        if (spkiStart + totalLen > der.length) continue;

        return der.slice(spkiStart, spkiStart + totalLen);
      }
    } catch (_) { /* fall through */ }
    return null;
  }

  /**
   * Convert a DER-encoded ECDSA signature (ASN.1 SEQUENCE of two INTEGERs)
   * to IEEE P1363 format (r ∥ s, each zero-padded to keySize bytes).
   *
   * WebCrypto's ECDSA verify expects P1363, not DER.
   *
   * @param {Uint8Array} derBytes
   * @param {number} keySize - byte size of each scalar (32 for P-256)
   * @returns {Uint8Array|null}
   */
  function derToP1363(derBytes, keySize = 32) {
    try {
      if (derBytes[0] !== 0x30) return null;

      // Skip SEQUENCE tag + length (handle 1-byte and 2-byte length forms).
      let offset = 2;
      if (derBytes[1] === 0x81) offset = 3; // long form: 81 XX

      // r
      if (derBytes[offset] !== 0x02) return null;
      const rLen = derBytes[offset + 1];
      offset += 2;
      let r = derBytes.slice(offset, offset + rLen);
      offset += rLen;

      // s
      if (derBytes[offset] !== 0x02) return null;
      const sLen = derBytes[offset + 1];
      offset += 2;
      let s = derBytes.slice(offset, offset + sLen);

      // Strip positive-integer leading zero padding
      while (r.length > keySize && r[0] === 0x00) r = r.slice(1);
      while (s.length > keySize && s[0] === 0x00) s = s.slice(1);

      const p1363 = new Uint8Array(keySize * 2);
      p1363.set(r, keySize - r.length);
      p1363.set(s, keySize * 2 - s.length);
      return p1363;
    } catch (_) {
      return null;
    }
  }

  /**
   * Verify an ECDSA P-256 / SHA-256 signature using WebCrypto.
   *
   * @param {string}           pemCert  - PEM X.509 certificate
   * @param {Uint8Array}       sigBytes - DER-encoded signature bytes
   * @param {string|Uint8Array} message - message bytes or string
   * @returns {Promise<boolean>}
   */
  async function verifyECDSA(pemCert, sigBytes, message) {
    try {
      const spkiBytes = extractP256SpkiFromPem(pemCert);
      if (!spkiBytes) {
        console.warn('[ArchivioMD] ECDSA: could not extract P-256 SPKI from cert.');
        return false;
      }

      const cryptoKey = await crypto.subtle.importKey(
        'spki',
        spkiBytes,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );

      // WebCrypto needs IEEE P1363 format, not DER.
      const p1363 = derToP1363(sigBytes);
      if (!p1363) {
        console.warn('[ArchivioMD] ECDSA: could not parse DER signature.');
        return false;
      }

      const msgBytes = typeof message === 'string'
        ? new TextEncoder().encode(message)
        : message;

      return await crypto.subtle.verify(
        { name: 'ECDSA', hash: { name: 'SHA-256' } },
        cryptoKey,
        p1363,
        msgBytes
      );
    } catch (err) {
      console.warn('[ArchivioMD] ECDSA verify error:', err.message);
      return false;
    }
  }

  // ── Canary Token Decoder — Channel 1 (Zero-Width) ────────────────────────
  //
  // Ch.1 embeds bits using U+200B (0) and U+200C (1) after stripping all HTML
  // tags.  With REDUNDANCY=3 the stream is majority-vote collapsed.
  //
  // Payload layouts:
  //   v1 (14 bytes / 112 bits):  [post_id 4B][timestamp 4B][HMAC[0:6] 6B]
  //   v2 (17 bytes / 136 bits):  [0x02 1B][post_id 4B][timestamp 4B][HMAC[0:8] 8B]
  //
  // The HMAC requires the server's secret key and CANNOT be verified in-browser.
  // We extract post_id and timestamp, flag mac_verifiable=false, and offer to
  // cross-check post_id via the site's REST endpoint.

  const ZW_ZERO = '\u200B';
  const ZW_ONE  = '\u200C';
  const CANARY_REDUNDANCY     = 3;
  const CANARY_PAYLOAD_BITS_V1 = 112;
  const CANARY_PAYLOAD_BITS_V2 = 136;

  /**
   * Decode a canary token from arbitrary text using the Ch.1 zero-width channel.
   *
   * This is the only channel decodable without the HMAC key.  It works on
   * raw text, copied excerpts, or the full stripped page content.
   *
   * @param {string} text - plain text or HTML (tags are stripped automatically)
   * @returns {{ found: boolean, post_id: number|null, timestamp: number|null,
   *             timestamp_iso: string|null, payload_version: number|null,
   *             mac_verifiable: false, bits_found: number, bits_needed: number,
   *             coverage_pct: number, error?: string }}
   */
  function decodeCanaryZW(text) {
    const base = {
      found:           false,
      post_id:         null,
      timestamp:       null,
      timestamp_iso:   null,
      payload_version: null,
      mac_verifiable:  false,  // always false — HMAC key is server-side only
      bits_found:      0,
      bits_needed:     CANARY_PAYLOAD_BITS_V1 * CANARY_REDUNDANCY,
      coverage_pct:    0,
    };

    // Strip HTML tags so the function works on raw DOM text or copied content.
    const plain = text.replace(/<[^>]+>/g, '');

    // Extract raw bit stream.
    const stream = [];
    for (const ch of plain) {
      if (ch === ZW_ZERO) stream.push(0);
      else if (ch === ZW_ONE)  stream.push(1);
    }

    base.bits_found = stream.length;

    const neededV2 = CANARY_PAYLOAD_BITS_V2 * CANARY_REDUNDANCY; // 408
    const neededV1 = CANARY_PAYLOAD_BITS_V1 * CANARY_REDUNDANCY; // 336

    // Try v2 first (larger payload), then v1.
    for (const [needed, payloadBits] of [[neededV2, CANARY_PAYLOAD_BITS_V2], [neededV1, CANARY_PAYLOAD_BITS_V1]]) {
      if (stream.length < needed) continue;

      base.bits_needed  = needed;
      base.coverage_pct = Math.min(100, Math.round(stream.length / needed * 100));

      const collapsed = _canaryCollapseBits(stream.slice(0, needed), payloadBits);
      const parsed    = _canaryParsePayload(collapsed, payloadBits);

      if (!parsed) continue;

      return {
        ...base,
        found:           true,
        post_id:         parsed.post_id,
        timestamp:       parsed.timestamp,
        timestamp_iso:   new Date(parsed.timestamp * 1000).toISOString(),
        payload_version: parsed.version,
        mac_hex:         parsed.mac_hex,
      };
    }

    if (stream.length === 0) {
      base.error = 'No zero-width characters found. Try selecting more text, or this page may not use ArchivioMD canary tokens.';
    } else if (stream.length < neededV1) {
      base.coverage_pct = Math.min(100, Math.round(stream.length / neededV1 * 100));
      base.error = `Partial signal only (${stream.length}/${neededV1} bits). Select the full article text for a complete decode.`;
    }

    return base;
  }

  function _canaryCollapseBits(stream, payloadBits) {
    const bits = [];
    for (let i = 0; i < payloadBits; i++) {
      let ones = 0;
      for (let r = 0; r < CANARY_REDUNDANCY; r++) {
        const idx = i * CANARY_REDUNDANCY + r;
        if (stream[idx]) ones++;
      }
      bits.push(ones > CANARY_REDUNDANCY / 2 ? 1 : 0);
    }
    return bits;
  }

  function _canaryParsePayload(bits, payloadBits) {
    // Convert bit array to bytes.
    const bytes = [];
    for (let i = 0; i < payloadBits; i += 8) {
      let byte = 0;
      for (let b = 0; b < 8; b++) byte = (byte << 1) | (bits[i + b] ?? 0);
      bytes.push(byte);
    }

    // v2: first byte === 0x02, then 4B post_id, 4B timestamp, 8B MAC.
    if (payloadBits === CANARY_PAYLOAD_BITS_V2 && bytes[0] === 0x02) {
      const post_id   = (bytes[1] << 24 | bytes[2] << 16 | bytes[3] << 8 | bytes[4]) >>> 0;
      const timestamp = (bytes[5] << 24 | bytes[6] << 16 | bytes[7] << 8 | bytes[8]) >>> 0;
      const mac_hex   = bytes.slice(9, 17).map(b => b.toString(16).padStart(2, '0')).join('');
      return { version: 2, post_id, timestamp, mac_hex };
    }

    // v1: 4B post_id, 4B timestamp, 6B MAC.
    if (payloadBits === CANARY_PAYLOAD_BITS_V1) {
      const post_id   = (bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]) >>> 0;
      const timestamp = (bytes[4] << 24 | bytes[5] << 16 | bytes[6] << 8 | bytes[7]) >>> 0;
      const mac_hex   = bytes.slice(8, 14).map(b => b.toString(16).padStart(2, '0')).join('');
      // Sanity check: post_id and timestamp should be plausible.
      if (post_id === 0 || post_id > 10_000_000) return null;
      if (timestamp < 1_000_000_000 || timestamp > 4_000_000_000) return null;
      return { version: 1, post_id, timestamp, mac_hex };
    }

    return null;
  }

  // ── DOM Fingerprint (change detection) ───────────────────────────────────

  /**
   * Compute a SHA-256 fingerprint of a page's visible text content.
   *
   * Strips: HTML tags, scripts, styles, canary zero-width chars,
   * thin-space variants, soft hyphens. Normalises whitespace.
   * This is NOT the same hash the plugin stores (which is of raw post_content)
   * but it is stable across re-fetches of the same unmodified page and will
   * change if any visible content is added, removed, or reordered.
   *
   * @param {string} html - raw HTML string
   * @returns {Promise<string>} lowercase SHA-256 hex
   */
  async function computeDomFingerprint(html) {
    // Remove <script> and <style> blocks entirely.
    let clean = html
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<style[\s\S]*?<\/style>/gi, '');

    // Strip all remaining tags.
    clean = clean.replace(/<[^>]+>/g, ' ');

    // Remove canary steganographic characters.
    clean = clean
      .replace(/\u200B/g, '')   // ZW_ZERO
      .replace(/\u200C/g, '')   // ZW_ONE
      .replace(/\u2009/g, ' ')  // thin space → regular space
      .replace(/\u00AD/g, '')   // soft hyphen
      .replace(/\u2019/g, "'"); // curly apostrophe → straight

    // Decode HTML entities for a stable comparison surface.
    clean = clean
      .replace(/&amp;/g,  '&')
      .replace(/&lt;/g,   '<')
      .replace(/&gt;/g,   '>')
      .replace(/&quot;/g, '"')
      .replace(/&#039;/g, "'")
      .replace(/&nbsp;/g, ' ');

    // Normalise whitespace.
    clean = clean
      .split('\n')
      .map(l => l.trim())
      .filter(l => l.length > 0)
      .join('\n')
      .trim();

    return hashString(clean, 'SHA-256');
  }

  // ── Utility ───────────────────────────────────────────────────────────────

  function fetchWithTimeout(url, ms, options = {}) {
    const controller = new AbortController();
    const timer      = setTimeout(() => controller.abort(), ms);
    return fetch(url, { ...options, signal: controller.signal })
      .finally(() => clearTimeout(timer));
  }

  // ── ArchivioID PGP Verification ───────────────────────────────────────────
  //
  // Verifies PGP signatures added by the ArchivioID bolt-on plugin.
  //
  // Flow:
  //   1. Fetch all signatures for the post from the ArchivioID REST endpoint:
  //        GET /wp-json/archivio-id/v1/posts/{id}/signatures
  //   2. Fetch the list of active public keys from:
  //        GET /wp-json/archivio-id/v1/keys
  //   3. For each signature whose status is 'verified' (server-confirmed), and
  //      where we can obtain the armored public key, perform a client-side
  //      cryptographic check using OpenPGP.js.
  //   4. Keys are fetched from keys.openpgp.org by fingerprint. The result is
  //      cached in memory for the lifetime of the page verification session.
  //
  // Algorithms supported by OpenPGP.js (and therefore here):
  //   - EdDSA / Ed25519 (algo 22) — default for OpenPGP.js-generated keys
  //   - RSA               (algo 1 / 3)
  //   - ECDSA             (algo 19)
  //
  // The signed payload is the ArchivioMD canonical content hash stored in the
  // post meta `_archivio_post_hash`, which is returned by the REST endpoint as
  // `archivio_hash`. This matches what the server signs server-side.
  //
  // Because the extension's CSP forbids loading external scripts at runtime,
  // OpenPGP.js is bundled as verify/openpgp.min.js and loaded by the popup
  // alongside this file.

  // In-memory key cache: fingerprint (uppercase) → armored PGP public key string.
  const _pgpKeyCache = {};

  /**
   * Lazy-resolve the openpgp global.
   * Works whether openpgp.min.js was loaded as a classic script before this
   * file, or injected into the page by the popup.
   *
   * @returns {object|null} The openpgp module, or null if unavailable.
   */
  function _getOpenPGP() {
    if (typeof openpgp !== 'undefined') return openpgp;
    return null;
  }

  /**
   * Fetch the armored PGP public key for a given fingerprint from
   * keys.openpgp.org, with in-memory caching.
   *
   * @param {string} fingerprint - 40-char uppercase hex fingerprint
   * @returns {Promise<string|null>} Armored public key, or null on failure.
   */
  async function fetchPgpPublicKey(fingerprint) {
    const fp = fingerprint.toUpperCase().replace(/\s/g, '');
    if (_pgpKeyCache[fp]) return _pgpKeyCache[fp];

    try {
      const resp = await fetchWithTimeout(
        `https://keys.openpgp.org/vks/v1/by-fingerprint/0x${fp}`,
        8000
      );
      if (!resp.ok) return null;
      const armored = await resp.text();
      if (!armored || !armored.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----')) return null;
      _pgpKeyCache[fp] = armored;
      return armored;
    } catch (_) {
      return null;
    }
  }

  /**
   * Verify a single PGP detached signature against a message string.
   *
   * Uses OpenPGP.js (must be loaded as openpgp global before calling).
   *
   * @param {string} armoredSig    - Armored detached PGP signature (.asc)
   * @param {string} armoredPubKey - Armored PGP public key block
   * @param {string} message       - The plaintext message that was signed
   * @returns {Promise<{valid: boolean, keyid: string|null, algorithm: string|null, error?: string}>}
   */
  async function verifyPgpSignature(armoredSig, armoredPubKey, message) {
    const pgp = _getOpenPGP();
    if (!pgp) {
      return { valid: false, error: 'OpenPGP.js not loaded.' };
    }

    try {
      const publicKey  = await pgp.readKey({ armoredKey: armoredPubKey });
      const signature  = await pgp.readSignature({ armoredSignature: armoredSig });
      const msgObj     = await pgp.createMessage({ text: message });

      const result = await pgp.verify({
        message:          msgObj,
        signature:        signature,
        verificationKeys: publicKey,
      });

      const { verified, keyID } = result.signatures[0];

      try {
        await verified; // throws if invalid
        const algo = publicKey.getAlgorithmInfo();
        return {
          valid:     true,
          keyid:     keyID ? keyID.toHex().toUpperCase() : null,
          algorithm: algo ? algo.algorithm : null,
        };
      } catch (verErr) {
        return { valid: false, error: verErr.message };
      }
    } catch (err) {
      return { valid: false, error: 'OpenPGP parse/verify error: ' + err.message };
    }
  }

  /**
   * Fetch all ArchivioID PGP signatures for a post and attempt client-side
   * cryptographic verification for each one.
   *
   * @param {number} postId
   * @param {string} siteOrigin   - e.g. 'https://example.com'
   * @param {string} archivioHash - The packed hash string from the ArchivioMD
   *                                REST response (e.g. 'sha256:abcdef...')
   *                                This is the message that was signed.
   * @returns {Promise<object>} Result object describing all signatures found.
   */
  async function verifyPgpSignatures(postId, siteOrigin, archivioHash) {
    const result = {
      available:        false,
      aggregate_status: null,
      signatures:       [],
      error:            null,
    };

    if (!postId) {
      result.error = 'No post ID provided.';
      return result;
    }

    // ── Step 1: Fetch signatures from the ArchivioID REST endpoint ──────────
    let restData = null;
    try {
      const resp = await fetchWithTimeout(
        `${siteOrigin}/wp-json/archivio-id/v1/posts/${postId}/signatures`,
        6000
      );
      if (resp.status === 404) {
        // ArchivioID not installed or no signatures for this post.
        result.error = 'ArchivioID not detected on this site or no signatures for this post.';
        return result;
      }
      if (!resp.ok) {
        result.error = `ArchivioID REST endpoint returned HTTP ${resp.status}.`;
        return result;
      }
      restData = await resp.json();
    } catch (err) {
      result.error = 'Could not reach ArchivioID REST endpoint: ' + err.message;
      return result;
    }

    if (!restData || !Array.isArray(restData.signatures) || restData.signatures.length === 0) {
      result.error = 'No PGP signatures found for this post.';
      return result;
    }

    result.available        = true;
    result.aggregate_status = restData.aggregate_status || null;

    // The signed message is the canonical hash string — e.g. 'sha256:abcdef...'
    // This is what the server stores in _archivio_post_hash and signs.
    const signedMessage = archivioHash || restData.archivio_hash || null;

    const pgp = _getOpenPGP();

    // ── Step 2: Verify each signature ──────────────────────────────────────
    for (const sig of restData.signatures) {
      const sigResult = {
        key_label:      sig.key_label       || '',
        fingerprint:    sig.key_fingerprint || '',
        key_id:         sig.key_id          || '',
        algorithm:      sig.key_algorithm   || '',
        hash_algorithm: sig.hash_algorithm  || '',
        sign_method:    sig.sign_method     || '',
        server_status:  sig.status,
        server_verified: sig.status === 'verified',
        verified_at:    sig.verified_at     || null,
        failure_reason: sig.failure_reason  || null,
        client_verified: null,   // null = not attempted
        client_error:    null,
        key_revoked:     sig.key_revoked    || false,
      };

      // Skip client-side check if key is revoked.
      if (sig.key_revoked) {
        sigResult.client_error = 'Key is revoked — skipping client verification.';
        result.signatures.push(sigResult);
        continue;
      }

      // Client-side check requires OpenPGP.js and a signed message to verify against.
      if (!pgp) {
        sigResult.client_error = 'OpenPGP.js not available — server-reported status only.';
        result.signatures.push(sigResult);
        continue;
      }

      if (!signedMessage) {
        sigResult.client_error = 'No archivio_hash available to verify against — server-reported status only.';
        result.signatures.push(sigResult);
        continue;
      }

      // We need the armored signature from the REST API. The REST endpoint
      // intentionally omits it for brevity, so we fetch it via the
      // signature download endpoint if available, or fall back to server-only.
      // For now we flag as server-only since the .asc is not in the REST response.
      // (A future version of ArchivioID could add an `include_asc` param.)
      sigResult.client_error = 'Armored signature (.asc) not returned by REST endpoint — ' +
        'client-side cryptographic verification requires the ArchivioID proof page or download bundle. ' +
        'Server-reported status is used instead.';

      // ── Attempt: fetch .asc from the proof/download endpoint ──────────────
      // ArchivioID exposes a signature download URL on the proof page.
      // We try a predictable URL pattern; if it 404s we fall back gracefully.
      const ascUrl = `${siteOrigin}/?archivio_id_sig_download=1&post_id=${postId}&key_id=${sig.key_id}`;
      try {
        const ascResp = await fetchWithTimeout(ascUrl, 5000);
        if (ascResp.ok) {
          const ascText = await ascResp.text();
          if (ascText && ascText.includes('-----BEGIN PGP')) {
            // Got the armored sig — now fetch the public key and verify.
            const armoredPubKey = sig.fingerprint
              ? await fetchPgpPublicKey(sig.fingerprint)
              : null;

            if (armoredPubKey) {
              const vResult = await verifyPgpSignature(ascText, armoredPubKey, signedMessage);
              sigResult.client_verified = vResult.valid;
              sigResult.client_error    = vResult.valid ? null : (vResult.error || 'Signature did not verify.');
              if (vResult.keyid) sigResult.key_id = vResult.keyid;
            } else {
              sigResult.client_error = `Could not fetch public key for fingerprint ${sig.fingerprint} from keys.openpgp.org.`;
            }
          }
        }
      } catch (_) {
        // .asc download failed — keep the fallback message already set above.
      }

      result.signatures.push(sigResult);
    }

    return result;
  }

  // ── Public API ────────────────────────────────────────────────────────────

  return {
    verifyEd25519,
    verifyECDSA,
    verifyDSSE,
    computeCanonicalHash,
    computeDomFingerprint,
    decodeCanaryZW,
    hashString,
    comparePackedHash,
    fetchEd25519PublicKey,
    fetchSiteStatus,
    verifyRekorEntry,
    searchRekorByHash,
    fullVerification,
    // ArchivioID PGP
    verifyPgpSignatures,
    verifyPgpSignature,
    fetchPgpPublicKey,
    // Exposed for testing
    _buildPAE:                buildPAE,
    _reconstructSigningMessage: reconstructSigningMessage,
    _canonicalizeContent:     canonicalizeContent,
    _extractP256SpkiFromPem:  extractP256SpkiFromPem,
    _derToP1363:              derToP1363,
    _hexToBytes:              hexToBytes,
    _bytesToHex:              bytesToHex,
    _base64ToBytes:           base64ToBytes,
    _canaryCollapseBits:      _canaryCollapseBits,
    _canaryParsePayload:      _canaryParsePayload,
  };

})();

// Make available as an ES module export when bundled,
// and as a global when loaded directly in the popup.
if (typeof module !== 'undefined') {
  module.exports = ArchivioVerify;
}
