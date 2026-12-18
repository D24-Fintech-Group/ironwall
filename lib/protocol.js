'use strict';

/**
 * Protocol-level checks: who the client is, and whether the request line and
 * headers are well-formed. None of this needs the rule engine; it is a handful
 * of comparisons per request.
 */

const { parseIp, classify, CLOUDFLARE_SET } = require('./ip');
const { decodePath, F_NUL, F_OVERLONG } = require('./normalize');
const { safeEqual } = require('./util');

const BODYLESS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT']);
const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9._-]{0,253}[a-z0-9])?|\[[0-9a-f:.]{2,45}\])(?::\d{1,5})?$/i;
const SINGLETON = new Set(['host', 'content-length', 'transfer-encoding', 'content-type', 'authorization', 'origin', 'content-encoding', 'expect', 'upgrade']);
// Headers a framework sets for itself and must never accept from the outside.
const INTERNAL_HEADERS = ['x-middleware-subrequest', 'x-middleware-invoke', 'x-invoke-path', 'x-invoke-query', 'x-invoke-status', 'x-invoke-output', 'x-invoke-error', 'x-now-route-matches'];
const OVERRIDE_HEADERS = ['x-http-method-override', 'x-http-method', 'x-method-override'];
const REWRITE_HEADERS = ['x-original-url', 'x-rewrite-url', 'x-original-uri', 'x-forwarded-uri'];
const FORWARD_HEADERS = ['x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-forwarded-port', 'x-forwarded-prefix', 'x-forwarded-server', 'x-forwarded-scheme', 'x-forwarded-ssl', 'forwarded', 'x-real-ip', 'x-client-ip', 'true-client-ip', 'cf-connecting-ip', 'x-original-host', 'x-host', 'x-cluster-client-ip', 'fastly-client-ip', 'x-azure-clientip'];
// The subset that decides which host an application builds its links and cache keys from.
const HOST_FORWARD_HEADERS = ['x-forwarded-host', 'x-original-host', 'x-host', 'x-forwarded-server'];
const LOG_BREAK = /[\x00-\x08\x0a-\x1f\x7f\u0085\u2028\u2029]/;

function violation(id, status, strikes, detail) {
  return { id, status, strikes, detail: detail || '' };
}

/**
 * Work out the client address. Forwarding headers are believed only when the
 * TCP peer is a configured proxy; otherwise anyone could forge their address
 * and dodge bans and rate limits.
 */
function resolveClient(req, cfg) {
  const sock = req.socket || req.connection;
  const peer = parseIp((sock && sock.remoteAddress) || '');
  const tp = cfg.trustProxy;
  const out = { ip: peer, peer, viaProxy: false, peerTrusted: false, infra: false, auto: false };
  if (tp.auto) {
    if (peer !== null && CLOUDFLARE_SET.hasParsed(peer)) {
      // Cloudflare's edge. It always sets CF-Connecting-IP itself, so from these addresses the header can be believed.
      out.peerTrusted = true;
      out.auto = true;
      const h = req.headers['cf-connecting-ip'];
      const p = typeof h === 'string' && h.length !== 0 && h.length <= 64 ? parseIp(h) : null;
      if (p !== null) { out.ip = p; out.viaProxy = true; } else out.infra = true; // an edge address is never one client
    }
    return out;
  }
  if (!tp.any && tp.set === null) return out;
  if (!tp.any && !tp.set.hasParsed(peer)) return out;
  out.peerTrusted = true;
  const h = req.headers[cfg.clientIpHeader];
  if (typeof h !== 'string' || h.length === 0 || h.length > 2048) return out;
  if (cfg.clientIpHeader === 'x-forwarded-for') {
    // Walk from the proxy closest to us towards the client, skipping proxies we trust.
    const parts = h.split(',');
    let candidate = null;
    for (let i = parts.length - 1; i >= 0; i--) {
      const p = parseIp(parts[i]);
      if (p === null) break;
      candidate = p;
      if (tp.any || !tp.set.hasParsed(p)) break;
    }
    if (candidate !== null) { out.ip = candidate; out.viaProxy = true; }
  } else if (cfg.clientIpHeader === 'forwarded') {
    const m = /for=("?)(\[[^\]]{2,45}\](?::\d{1,5})?|[^;,"\s]{1,64})\1/i.exec(h.slice(h.lastIndexOf(',') + 1));
    const p = m ? parseIp(m[2]) : null;
    if (p !== null) { out.ip = p; out.viaProxy = true; }
  } else {
    const p = parseIp(h);
    if (p !== null) { out.ip = p; out.viaProxy = true; }
  }
  return out;
}

function isSecure(req, client) {
  const sock = req.socket || req.connection;
  if (sock && sock.encrypted) return true;
  if (client.peerTrusted) {
    const xfp = req.headers['x-forwarded-proto'];
    if (typeof xfp === 'string' && xfp.split(',')[0].trim().toLowerCase() === 'https') return true;
    const cfv = req.headers['cf-visitor'];
    if (typeof cfv === 'string' && cfv.indexOf('"https"') !== -1) return true;
  }
  return false;
}

/** Decode the header of a JSON Web Token without verifying it. */
function jwtHeader(token) {
  const dot = token.indexOf('.');
  if (dot < 4 || dot > 2048) return null;
  try {
    const obj = JSON.parse(Buffer.from(token.slice(0, dot), 'base64url').toString('utf8'));
    return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : null;
  } catch (_) { return null; }
}

/**
 * @returns {object|null} a violation, or null when the request is well-formed.
 * Side effects: strips headers that must not be trusted; fills ctx.path, ctx.query, ctx.pathDecoded, ctx.host.
 */
function checkProtocol(req, ctx, cfg) {
  const headers = req.headers;
  const method = req.method;
  const L = cfg.limits;

  // ---- request line --------------------------------------------------------------------------
  if (!cfg.methods.has(method)) return violation('protocol.method', 405, 2, method);
  const url = req.url || '';
  if (url.length > L.url) return violation('protocol.url-too-long', 414, 1);
  if (url.charCodeAt(0) !== 47) {
    if (!(url === '*' && method === 'OPTIONS')) return violation('protocol.absolute-uri', 400, 3);
  }
  const q = url.indexOf('?');
  const rawPath = q === -1 ? url : url.slice(0, q);
  ctx.path = rawPath;
  ctx.query = q === -1 ? '' : url.slice(q + 1);
  const dp = decodePath(rawPath);
  if ((dp.flags & F_NUL) !== 0) return violation('protocol.null-byte', 400, 5);
  if ((dp.flags & F_OVERLONG) !== 0) return violation('protocol.overlong-utf8', 400, 5);
  const path = dp.path;
  ctx.pathDecoded = path;
  if (path.indexOf('\\') !== -1) return violation('protocol.backslash-in-path', 400, 3);
  if (path.indexOf('..') !== -1 && /(?:^|\/)\.\.(?:\/|$)|\.\.;/.test(path)) return violation('protocol.path-traversal', 400, 5);
  if (path.length > 1) {
    let segs = 0;
    for (let i = 0; i < path.length; i++) if (path.charCodeAt(i) === 47) segs++;
    if (segs > L.pathSegments) return violation('protocol.path-depth', 414, 1);
  }

  // ---- header block ----------------------------------------------------------------------------
  const raw = req.rawHeaders;
  if (raw && raw.length / 2 > L.headers) return violation('protocol.too-many-headers', 431, 2);
  if (raw) {
    let seenMask = null;
    for (let i = 0; i < raw.length; i += 2) {
      const v = raw[i + 1];
      if (typeof v === 'string' && v.length > L.headerValue) return violation('protocol.header-too-long', 431, 2, raw[i]);
      const name = raw[i].toLowerCase();
      if (SINGLETON.has(name)) {
        if (seenMask === null) seenMask = new Set();
        if (seenMask.has(name)) return violation('protocol.duplicate-header', 400, 3, name);
        seenMask.add(name);
      }
    }
  }

  // ---- message framing (request smuggling) -------------------------------------------------------
  const te = headers['transfer-encoding'];
  const cl = headers['content-length'];
  if (te !== undefined) {
    if (cl !== undefined) return violation('protocol.smuggling-cl-te', 400, 5);
    if (String(te).trim().toLowerCase() !== 'chunked') return violation('protocol.smuggling-te', 400, 5, String(te).slice(0, 40));
    if (BODYLESS.has(method)) return violation('protocol.body-on-bodyless-method', 400, 3);
  }
  if (cl !== undefined) {
    if (!/^\d{1,15}$/.test(cl)) return violation('protocol.content-length', 400, 5);
    if (cl !== '0' && BODYLESS.has(method) && !(method === 'GET' && cfg.allowGetBody)) return violation('protocol.body-on-bodyless-method', 400, 2);
  }
  const expect = headers.expect;
  if (expect !== undefined) {
    if (String(expect).toLowerCase() !== '100-continue' || BODYLESS.has(method)) return violation('protocol.smuggling-expect', 400, 3);
  }

  // ---- Host ---------------------------------------------------------------------------------------
  const hostHeader = headers.host !== undefined ? headers.host : headers[':authority'];
  let host = '';
  if (typeof hostHeader === 'string' && hostHeader.length) {
    if (hostHeader.length > 300 || !HOST_RE.test(hostHeader)) return violation('protocol.host-invalid', 400, 3);
    host = hostHeader.toLowerCase();
  } else if (req.httpVersionMajor === 1 && req.httpVersionMinor === 1) {
    return violation('protocol.host-missing', 400, 2);
  }
  ctx.hostHeader = host;
  let bare = host;
  if (bare.charCodeAt(0) === 91) { const e = bare.indexOf(']'); bare = e === -1 ? bare : bare.slice(0, e + 1); }
  else { const c = bare.lastIndexOf(':'); if (c !== -1) bare = bare.slice(0, c); }
  if (bare.endsWith('.')) bare = bare.slice(0, -1);
  ctx.host = bare;
  if (cfg.allowedHosts !== null && !cfg.allowedHosts(bare)) return violation('protocol.host-not-allowed', 421, 1, bare.slice(0, 80));
  // Behind a proxy the application builds its links from the forwarded host, so that name has to
  // pass the same list. Only the first entry is read: a chain is the proxies' business.
  if (cfg.allowedHosts !== null) {
    const fwd = headers['x-forwarded-host'];
    if (typeof fwd === 'string' && fwd.length !== 0 && fwd.length < 300) {
      const comma = fwd.indexOf(',');
      let name = (comma === -1 ? fwd : fwd.slice(0, comma)).trim().toLowerCase();
      if (name.charCodeAt(0) === 91) { const e = name.indexOf(']'); name = e === -1 ? name : name.slice(0, e + 1); }
      else { const c = name.lastIndexOf(':'); if (c !== -1) name = name.slice(0, c); }
      if (name.endsWith('.')) name = name.slice(0, -1);
      if (name.length !== 0 && !cfg.allowedHosts(name)) return violation('protocol.forwarded-host-not-allowed', 421, 2, name.slice(0, 80));
    }
  }

  // ---- headers that must not come from outside ---------------------------------------------------------
  for (let i = 0; i < INTERNAL_HEADERS.length; i++) {
    if (headers[INTERNAL_HEADERS[i]] !== undefined) return violation('protocol.internal-header', 400, 5, INTERNAL_HEADERS[i]);
  }
  for (let i = 0; i < OVERRIDE_HEADERS.length; i++) {
    const n = OVERRIDE_HEADERS[i];
    if (headers[n] !== undefined) {
      if (cfg.methodOverride === 'block') return violation('protocol.method-override', 400, 2, n);
      if (cfg.methodOverride === 'strip') delete headers[n];
    }
  }
  // A proxy forwards an unknown header it was given, so peer trust says nothing about who set
  // these: the end client can smuggle one through a trusted CDN. They go for every request.
  if (cfg.rewriteHeaders !== 'allow') {
    for (let i = 0; i < REWRITE_HEADERS.length; i++) {
      const n = REWRITE_HEADERS[i];
      if (headers[n] === undefined) continue;
      if (cfg.rewriteHeaders === 'block') return violation('protocol.rewrite-header', 400, 3, n);
      delete headers[n];
    }
  }
  // When the proxy ranges are known, forwarding headers from anyone else are forgeries.
  if ((cfg.trustProxy.set !== null) && !ctx.client.peerTrusted) {
    for (let i = 0; i < FORWARD_HEADERS.length; i++) if (headers[FORWARD_HEADERS[i]] !== undefined) delete headers[FORWARD_HEADERS[i]];
  } else if (cfg.forwardedHost !== 'allow' && !ctx.client.peerTrusted) {
    // No proxy was declared, so the peer is the client, and a client naming the host for the
    // links this application builds is poisoning reset mail or a shared cache.
    for (let i = 0; i < HOST_FORWARD_HEADERS.length; i++) {
      const n = HOST_FORWARD_HEADERS[i];
      if (headers[n] === undefined) continue;
      if (cfg.forwardedHost === 'block') return violation('protocol.forwarded-host', 400, 2, n);
      delete headers[n];
    }
  }

  // ---- body metadata -----------------------------------------------------------------------------------
  const ct = headers['content-type'];
  if (ct !== undefined) {
    if (ct.length > 512) return violation('protocol.content-type', 400, 2);
    const cs = /;\s*charset\s*=\s*"?([^";\s]{1,40})"?/i.exec(ct);
    if (cs !== null && !cfg.charsets.has(cs[1].toLowerCase())) return violation('protocol.charset', 415, 2, cs[1].slice(0, 40));
    if (/charset\s*=[^;]*;[\s\S]*charset\s*=/i.test(ct)) return violation('protocol.charset', 415, 3, 'duplicate');
  }
  const ce = headers['content-encoding'];
  if (ce !== undefined) {
    const v = String(ce).trim().toLowerCase();
    if (v.indexOf(',') !== -1 || !cfg.contentEncodings.has(v)) return violation('protocol.content-encoding', 415, 2, v.slice(0, 40));
  }
  // A browser asks for four codings in about thirty characters. Hundreds of them, or one token
  // repeated to a few hundred bytes, is a fuzzer or an attempt to make a proxy compress twice.
  const ae = headers['accept-encoding'];
  if (ae !== undefined && ae.length > 256) return violation('protocol.accept-encoding', 400, 2, String(ae).slice(0, 40));
  const range = headers.range;
  if (range !== undefined) {
    let commas = 0;
    for (let i = 0; i < range.length; i++) if (range.charCodeAt(i) === 44) commas++;
    if (commas >= L.rangeParts) return violation('protocol.range', 416, 2);
  }

  // ---- credentials -----------------------------------------------------------------------------------------
  const auth = headers.authorization;
  if (auth !== undefined && auth.length > 6) {
    const scheme = auth.slice(0, 7).toLowerCase();
    if (scheme.startsWith('basic ')) {
      const decoded = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
      if (LOG_BREAK.test(decoded)) return violation('protocol.credentials-control-char', 400, 3);
      ctx.basicUser = decoded.slice(0, Math.max(0, decoded.indexOf(':') === -1 ? decoded.length : decoded.indexOf(':'))).slice(0, 256);
    } else if (scheme === 'bearer ' && cfg.jwt) {
      const token = auth.slice(7).trim();
      if (token.charCodeAt(0) === 101 /* e */ && token.startsWith('eyJ')) {
        const h = jwtHeader(token);
        if (h !== null) {
          if (typeof h.alg === 'string' && h.alg.toLowerCase() === 'none') return violation('jwt.alg-none', 401, 5);
          if (h.jwk !== undefined || h.jku !== undefined || h.x5u !== undefined) return violation('jwt.embedded-key', 401, 5);
          ctx.jwtHeader = h;
        }
      }
    }
  }
  return null;
}

/** Enforce "only our proxy may talk to this server". */
function checkOriginLock(req, ctx, cfg) {
  if (cfg.requireProxy && !ctx.client.peerTrusted) {
    // Loopback is exempt so that health checks and local tooling on the machine itself keep working.
    if (classify(ctx.client.peer) !== 'loopback') return violation('origin.not-via-proxy', 403, 0);
  }
  if (cfg.originSecret !== null) {
    const v = req.headers[cfg.originSecret.header];
    if (typeof v !== 'string' || !safeEqual(v, cfg.originSecret.value)) return violation('origin.secret-mismatch', 403, 0);
    delete req.headers[cfg.originSecret.header];
  }
  return null;
}

module.exports = { resolveClient, isSecure, checkProtocol, checkOriginLock, jwtHeader, violation, BODYLESS, FORWARD_HEADERS };
