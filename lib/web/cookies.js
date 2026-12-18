'use strict';

/**
 * Set-Cookie on the way out.
 *
 * lib/response.js already completes a cookie with Secure (over HTTPS), SameSite and HttpOnly
 * for session-named cookies. What is left is what the cookie's own name promises:
 *
 *   __Host-  the browser accepts it only with Secure, Path=/ and no Domain
 *   __Secure- the browser accepts it only with Secure
 *   SameSite=None  the browser accepts it only with Secure
 *
 * A cookie that breaks one of those is dropped by the browser, so completing it is a repair,
 * not a change of behaviour. A cookie is never renamed and never given a different Path or
 * Domain: that would be the application's decision, so it is reported instead.
 */

const { SESSION_COOKIE } = require('../core/request');

/** The attributes of one Set-Cookie value. */
function parse(cookie) {
  const eq = cookie.indexOf('=');
  if (eq < 1) return null;
  const name = cookie.slice(0, eq).trim();
  if (name.length === 0 || name.length > 256) return null;
  const out = { name, secure: false, httpOnly: false, path: null, domain: null, sameSite: '' };
  let start = cookie.indexOf(';');
  // Every attribute is scanned, however many there are: each one costs O(1) and stopping early
  // made a Domain or Path behind a run of filler attributes invisible, so the prefix check
  // passed a cookie the browser then rejects. What is reported is bounded, not what is read.
  while (start !== -1) {
    let end = cookie.indexOf(';', start + 1);
    if (end === -1) end = cookie.length;
    const part = cookie.slice(start + 1, end).trim();
    const c = part.indexOf('=');
    const key = (c === -1 ? part : part.slice(0, c)).toLowerCase();
    const value = c === -1 ? '' : part.slice(c + 1).trim();
    if (key === 'secure') out.secure = true;
    else if (key === 'httponly') out.httpOnly = true;
    else if (key === 'path') out.path = value;
    else if (key === 'domain') out.domain = value;
    else if (key === 'samesite') out.sameSite = value.toLowerCase();
    start = end === cookie.length ? -1 : end;
  }
  return out;
}

/**
 * @param {string} cookie one Set-Cookie value, after lib/response.js has completed it
 * @param {object} ctx request context
 * @param {boolean} repair false while the repair rule only learns: nothing is changed
 * @param {Array} found findings are pushed here as { id, detail }
 * @returns {string} the cookie, with what its own name requires added
 */
function harden(cookie, ctx, repair, found) {
  const c = parse(cookie);
  if (c === null) return cookie;
  const lower = c.name.toLowerCase();
  const hostPrefix = lower.startsWith('__host-');
  const securePrefix = hostPrefix || lower.startsWith('__secure-');
  let add = '';
  if ((securePrefix || c.sameSite === 'none') && !c.secure) {
    found.push({ id: 'web.cookie-prefix', detail: c.name.slice(0, 60) + ': Secure added' });
    if (repair) add += '; Secure';
  }
  if (hostPrefix && c.path === null) {
    found.push({ id: 'web.cookie-prefix', detail: c.name.slice(0, 60) + ': Path=/ added' });
    if (repair) add += '; Path=/';
  }
  if (hostPrefix && (c.domain !== null || (c.path !== null && c.path !== '/'))) {
    // Changing Path or dropping Domain is the application's call: the cookie would scope
    // differently afterwards. Say what the browser will do with it instead.
    found.push({ id: 'web.cookie-prefix-conflict', detail: c.name.slice(0, 60) + ': __Host- with ' + (c.domain !== null ? 'Domain' : 'Path ' + String(c.path).slice(0, 20)) });
  } else if (!securePrefix && SESSION_COOKIE.test(c.name)) {
    // A session cookie without the prefix can be overwritten by any subdomain, however it
    // was set. Only the team can rename it; the name itself is no secret.
    found.push({ id: 'web.cookie-session-prefix', detail: c.name.slice(0, 60) + ' is a session cookie without __Host-' });
  }
  return add === '' ? cookie : cookie + add;
}

/** True when a response hands out a session: it must never be stored by a cache. */
function setsSession(values) {
  for (let i = 0; i < values.length; i++) {
    const v = values[i];
    const eq = v.indexOf('=');
    if (eq < 1) continue;
    const name = v.slice(0, eq).trim();
    if (name.length !== 0 && v.slice(eq + 1, eq + 2) !== ';' && SESSION_COOKIE.test(name)) return true;
  }
  return false;
}

module.exports = { parse, harden, setsSession };
