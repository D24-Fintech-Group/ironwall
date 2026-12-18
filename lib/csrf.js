'use strict';

/**
 * Cross-site request forgery defence.
 *
 * Browsers label every request with where it came from (Sec-Fetch-Site, then
 * Origin, then Referer). A state-changing request that carries the user's
 * cookies but was started by another site is refused. Requests from non-browser
 * clients carry none of those headers and are not affected: forgery needs a browser.
 *
 * For the cases where that is not enough (a proxy that strips the headers, a
 * client that must prove intent explicitly) there is a stateless double-submit
 * token: a random nonce and an expiry signed with a per-process secret, handed
 * out in a readable cookie and echoed back in a header or a form field. The
 * signature also covers the credential the request carried when the token was
 * minted, so a token is only good for the session it was handed to: a sibling
 * subdomain that can write a cookie on the registrable domain gains nothing by
 * putting its own token in the victim's jar.
 */

const crypto = require('crypto');
const { SESSION_COOKIE } = require('./core/request');

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE']);
const ORIGIN_OF = /^([a-z][a-z0-9+.-]{0,31}:\/\/[^/?#]{1,255})/;

function originAllowed(origin, ctx, c) {
  const o = origin.toLowerCase().replace(/\/$/, '');
  if (c.origins.has(o)) return true;
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]+)$/.exec(o);
  if (m === null) return false;
  // http://example.com is not the origin of an https://example.com page, and anyone on the
  // network can mint it: on a secure request only a secure origin can be this site's own.
  if (ctx.secure && m[1] !== 'https') return false;
  const hostport = m[2];
  if (hostport === ctx.hostHeader) return true;
  let host = hostport;
  if (host.charCodeAt(0) !== 91) { const i = host.lastIndexOf(':'); if (i !== -1) host = host.slice(0, i); }
  if (host === ctx.host && hostport.indexOf(':') === -1 && ctx.hostHeader.indexOf(':') === -1) return true;
  // default ports: "https://example.com" and Host "example.com:443" are the same origin
  if (host === ctx.host && (ctx.hostHeader === host + ':443' || ctx.hostHeader === host + ':80' || hostport === host + ':443' || hostport === host + ':80')) return true;
  if (c.hostMatch !== null && c.hostMatch(host)) return true;
  return false;
}

/** The scheme and authority of an absolute URL, lower-cased. @returns {string|null} */
function originOf(url) {
  const m = ORIGIN_OF.exec(url.toLowerCase());
  return m === null ? null : m[1];
}

function tokenCfg(c) {
  if (c === null || typeof c !== 'object') return null;
  if (c.secret !== undefined) return c;
  if (c.token !== undefined && c.token !== null) return c.token;
  if (c.csrf !== undefined && c.csrf !== null) return c.csrf.token || null;
  return null;
}

function sign(t, nonce, exp, bind) {
  return crypto.createHmac('sha256', t.secret).update(nonce).update('.').update(String(exp)).update('.').update(bind).digest('base64url');
}

/**
 * The credential a request carries, in the same terms as the session identifier in
 * lib/core/request.js: the Authorization header, else the first session-named cookie.
 * '' when the request carries none, which keeps a first-visit form working.
 *
 * Derived from the request alone so that minting and verifying reach the same value;
 * it only ever goes into the HMAC, never onto the wire. The token's own cookie is left
 * out: a token cannot be bound to itself.
 * @returns {string}
 */
function bindingOf(req, selfCookie) {
  const h = (req && req.headers) || null;
  if (h === null) return '';
  const auth = h.authorization;
  if (typeof auth === 'string' && auth.length !== 0) return auth;
  const raw = h.cookie;
  if (typeof raw !== 'string' || raw.length === 0) return '';
  const parts = raw.split(';');
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    const eq = p.indexOf('=');
    if (eq === -1) continue;
    const name = p.slice(0, eq).trim();
    if (name === selfCookie) continue;
    const value = p.slice(eq + 1).trim();
    if (value.length >= 8 && SESSION_COOKIE.test(name)) return name + '=' + value;
  }
  return '';
}

function cookieValue(header, name) {
  if (typeof header !== 'string' || header.length === 0) return null;
  const parts = header.split(';');
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    const eq = p.indexOf('=');
    if (eq === -1) continue;
    if (p.slice(0, eq).trim() !== name) continue;
    return p.slice(eq + 1).trim();
  }
  return null;
}

function sameToken(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'latin1'), Buffer.from(b, 'latin1'));
}

/**
 * Mint a double-submit token. The value is self-contained: nothing is stored.
 * @param {object} cfg the resolved config, its `csrf` section, or the token section itself
 * @param {object} [req] the request the token is minted for. The token is bound to the credential
 *   that request carries, so one minted for a signed-in user verifies for nobody else; without a
 *   request (or on a request that carries no credential) it is bound to the anonymous caller,
 *   which is what a first-visit form needs and what a signed-in one stops accepting after sign-in.
 * @returns {{token: string, cookie: string}} the value to echo back, and a Set-Cookie header carrying it
 */
function issueToken(cfg, req) {
  const t = tokenCfg(cfg);
  if (t === null || !t.secret) throw new TypeError('ironwall: csrf token mode needs csrf.token.secret');
  const nonce = crypto.randomBytes(16).toString('base64url');
  const exp = Date.now() + (t.ttlMs || 43200000);
  const token = nonce + '.' + exp + '.' + sign(t, nonce, exp, bindingOf(req, t.cookie || 'ironwall.csrf'));
  // Readable by scripts on purpose: the page has to copy it into the request.
  const cookie = (t.cookie || 'ironwall.csrf') + '=' + token + '; Path=/; SameSite=Lax; Secure; Max-Age=' + Math.floor((t.ttlMs || 43200000) / 1000);
  return { token, cookie };
}

/** @returns {boolean} whether the value carries a live signature made with this secret, for this caller */
function tokenValid(t, value, now, bind) {
  if (typeof value !== 'string' || value.length < 24 || value.length > 256) return false;
  const first = value.indexOf('.');
  const second = value.indexOf('.', first + 1);
  if (first <= 0 || second <= first + 1) return false;
  const exp = Number(value.slice(first + 1, second));
  if (!Number.isFinite(exp) || exp <= now) return false;
  return sameToken(value.slice(second + 1), sign(t, value.slice(0, first), exp, bind));
}

/**
 * Check a double-submit token: the request has to present the same live, signed
 * value in the configured header (or body field) and in the cookie.
 * @param {object} cfg the resolved config, its `csrf` section, or the token section itself
 * @param {object} req the request (headers only)
 * @param {object} [body] the parsed body, for the form-field fallback
 * @returns {object|null} violation
 */
function verifyToken(cfg, req, body) {
  const t = tokenCfg(cfg);
  if (t === null || !t.secret) throw new TypeError('ironwall: csrf token mode needs csrf.token.secret');
  const h = (req && req.headers) || {};
  let sent = h[t.header || 'x-csrf-token'];
  if (typeof sent !== 'string' && body !== null && typeof body === 'object') {
    const field = body[t.field || '_csrf'];
    if (typeof field === 'string') sent = field;
  }
  const jar = cookieValue(h.cookie, t.cookie || 'ironwall.csrf');
  // Neither token verdict strikes: a tab left open across a logout, a page restored from the
  // back/forward cache and a client that simply does not know about the token all land here.
  if (typeof sent !== 'string' || sent === '' || jar === null) return { id: 'csrf.token-missing', status: 403, strikes: 0, detail: jar === null ? 'cookie' : 'token' };
  if (!sameToken(sent, jar) || !tokenValid(t, jar, Date.now(), bindingOf(req, t.cookie || 'ironwall.csrf'))) return { id: 'csrf.token-invalid', status: 403, strikes: 0, detail: '' };
  return null;
}

/** @returns {object|null} violation */
function checkCsrf(req, ctx, c) {
  if (SAFE.has(req.method)) return null;
  if (c.exclude !== null && c.exclude(ctx.pathDecoded)) return null;
  const h = req.headers;
  if (c.token !== undefined && c.token !== null) {
    const bad = verifyToken(c, req, ctx.body === undefined ? null : ctx.body);
    if (bad === null) return null; // a valid token proves intent in any mode
    if (c.mode === 'token') return bad;
  }
  if (c.mode === 'auto' && h.cookie === undefined) {
    const a = h.authorization;
    // Only ambient credentials can be abused cross-site: cookies and HTTP authentication the browser attaches by itself.
    if (a === undefined || !/^(?:basic|digest|negotiate|ntlm)\s/i.test(a)) return null;
  }
  const site = h['sec-fetch-site'];
  const origin = h.origin;
  // No cross-site verdict strikes, however blatant. The address a forged request arrives from is
  // the victim's: the attacker made someone else's browser send it. Striking it would let anyone
  // with a page on a busy site have that site's visitors banned from this one.
  if (typeof site === 'string') {
    if (site === 'same-origin' || site === 'none') return null;
    if (site === 'same-site' && c.sameSite === 'allow') return null;
    if (typeof origin === 'string' && origin !== 'null' && originAllowed(origin, ctx, c)) return null;
    return { id: 'csrf.cross-site', status: 403, strikes: 0, detail: typeof origin === 'string' ? origin.slice(0, 100) : site };
  }
  if (typeof origin !== 'string') {
    // Last resort: a browser that sends neither label still names the page the request came from.
    if (c.referer === false) return null;
    const ref = h.referer;
    if (typeof ref !== 'string' || ref === '') return null; // not a browser, or a browser too old to say
    const ro = originOf(ref);
    // A Referer that is not an absolute URL names no origin: a browser always sends one, so this is
    // a hand-made request carrying the user's ambient credentials with no provenance to judge it by,
    // which is not same-site and cannot be let through. No strike: a client that mangles its own
    // Referer is broken rather than proven hostile.
    if (ro === null) return { id: 'csrf.opaque-referer', status: 403, strikes: 0, detail: ref.slice(0, 100) };
    if (originAllowed(ro, ctx, c)) return null;
    // No strike: the Referer is advisory. Proxies, extensions and referrer policies rewrite or
    // truncate it, and a browser old enough to omit Origin omits it on honest cross-origin posts too.
    return { id: 'csrf.cross-site-referer', status: 403, strikes: 0, detail: ro.slice(0, 100) };
  }
  // No strike: sandboxed iframes, data: documents and some cross-origin redirect chains make a
  // browser send an opaque origin on requests the user meant.
  if (origin === 'null') return { id: 'csrf.opaque-origin', status: 403, strikes: 0, detail: 'null' };
  if (originAllowed(origin, ctx, c)) return null;
  return { id: 'csrf.cross-site', status: 403, strikes: 0, detail: origin.slice(0, 100) };
}

module.exports = { checkCsrf, originAllowed, issueToken, verifyToken, originOf };
