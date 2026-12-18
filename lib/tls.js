'use strict';

/**
 * TLS settings, including post-quantum key exchange.
 *
 * Traffic recorded today can be decrypted later by whoever holds a large enough
 * quantum computer, if the key exchange was classical. Hybrid key exchange
 * (X25519 combined with ML-KEM-768) closes that gap now, and costs nothing for
 * clients that do not support it: they fall back to the classical groups.
 */

const tls = require('tls');
const crypto = require('crypto');

const HYBRID_GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'];
const CLASSICAL_GROUPS = ['X25519', 'P-256', 'P-384'];
// TLS 1.3 suites first, then forward-secret AEAD suites for TLS 1.2. No CBC, no RSA key transport.
const CIPHERS = [
  'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256', 'TLS_AES_128_GCM_SHA256',
  'ECDHE-ECDSA-AES256-GCM-SHA384', 'ECDHE-RSA-AES256-GCM-SHA384', 'ECDHE-ECDSA-CHACHA20-POLY1305', 'ECDHE-RSA-CHACHA20-POLY1305',
  'ECDHE-ECDSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES128-GCM-SHA256'
].join(':');

const groupCache = new Map();

/** Does this Node.js/OpenSSL build know the named key-exchange group? */
function supportsGroup(name) {
  let known = groupCache.get(name);
  if (known === undefined) {
    try { tls.createSecureContext({ ecdhCurve: name }); known = true; } catch (_) { known = false; }
    groupCache.set(name, known);
  }
  return known;
}

/**
 * Options for https.createServer(), tls.createServer() and http2.createSecureServer().
 * Everything passed in is kept; missing settings get hardened defaults.
 * @param {object} [opts] any TLS options (key, cert, ...) plus:
 * @param {'prefer'|'require'|'off'} [opts.pq] 'prefer' (default) offers hybrid post-quantum groups first and classical groups
 *   as fallback; 'require' accepts only hybrid groups (clients without them cannot connect); 'off' leaves the groups alone
 * @returns {object}
 */
function tlsOptions(opts) {
  opts = opts || {};
  const pq = opts.pq === undefined ? 'prefer' : opts.pq;
  if (pq !== 'prefer' && pq !== 'require' && pq !== 'off') throw new TypeError('ironwall: tls pq must be "prefer", "require" or "off"');
  const out = Object.assign({}, opts);
  delete out.pq;
  if (out.minVersion === undefined) out.minVersion = pq === 'require' ? 'TLSv1.3' : 'TLSv1.2';
  if (out.ecdhCurve === undefined && pq !== 'off') {
    const hybrids = HYBRID_GROUPS.filter(supportsGroup);
    if (pq === 'require') {
      if (hybrids.length === 0) throw new Error('ironwall: this Node.js build has no post-quantum key exchange (needs OpenSSL 3.5 or later); cannot require it');
      out.ecdhCurve = hybrids.join(':');
    } else if (hybrids.length !== 0) {
      out.ecdhCurve = hybrids.concat(CLASSICAL_GROUPS).join(':');
    }
  }
  if (out.ciphers === undefined) out.ciphers = CIPHERS;
  if (out.honorCipherOrder === undefined) out.honorCipherOrder = true;
  // Node's default is 120 seconds, long enough for a handful of sources to hold every slot the
  // connection cap allows while sending nothing. An honest handshake finishes in well under a second.
  if (out.handshakeTimeout === undefined) out.handshakeTimeout = 10000;
  return out;
}

let statusCache = null;

/** What this runtime can do. Cheap after the first call. */
function pqStatus() {
  if (statusCache !== null) return statusCache;
  const groups = HYBRID_GROUPS.concat(['MLKEM768', 'MLKEM1024']).filter(supportsGroup);
  const canGenerate = (type) => { try { crypto.generateKeyPairSync(type); return true; } catch (_) { return false; } };
  statusCache = Object.freeze({
    node: process.version,
    openssl: process.versions.openssl,
    hybridKeyExchange: groups.includes('X25519MLKEM768'),
    keyExchangeGroups: Object.freeze(groups),
    mlKem: canGenerate('ml-kem-768'),
    mlDsa: canGenerate('ml-dsa-65'),
    slhDsa: canGenerate('slh-dsa-sha2-128f'),
    encapsulate: typeof crypto.encapsulate === 'function'
  });
  return statusCache;
}

/**
 * What was negotiated on a TLS connection.
 * @param {object} socket tls.TLSSocket (for a request: req.socket)
 * @returns {{protocol: string|null, cipher: string|null, group: string|null, postQuantum: boolean|null}|null}
 *   `group` and `postQuantum` are null where the runtime does not report the group (Node.js before 24)
 */
function connectionInfo(socket) {
  if (!socket || typeof socket.getProtocol !== 'function') return null;
  let group = null;
  try {
    const k = typeof socket.getEphemeralKeyInfo === 'function' ? socket.getEphemeralKeyInfo() : null;
    if (k && typeof k.name === 'string') group = k.name;
  } catch (_) { group = null; }
  const cipher = typeof socket.getCipher === 'function' ? socket.getCipher() : null;
  return { protocol: socket.getProtocol() || null, cipher: cipher && cipher.name ? cipher.name : null, group, postQuantum: group === null ? null : /MLKEM/i.test(group) };
}

module.exports = { tlsOptions, pqStatus, connectionInfo, supportsGroup, HYBRID_GROUPS, CLASSICAL_GROUPS };
