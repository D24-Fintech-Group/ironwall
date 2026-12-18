'use strict';

/**
 * What the firewall can see of an application's sessions.
 *
 * It sees two things and no more: the cookies a request carries, and the Set-Cookie headers
 * a response is about to send. From those it can tell whether a sign-in handed out a new
 * session identifier (if it did not, a fixed identifier an attacker planted still works),
 * whether a session cookie is guessable or lasts for years, and whether it leaves without
 * the attributes that keep it out of script and off other sites.
 *
 * None of this refuses a request: the package does not own the session, so it reports.
 */

const { SESSION_COOKIE } = require('../core/request');

const ATTRIBUTE = /^(httponly|secure|samesite|max-age|expires|path|domain|partitioned|priority)$/i;
const DIGITS = /^\d{1,24}$/;
const PRINTABLE = /^[\x20-\x7e]{1,256}$/;

/**
 * One Set-Cookie line.
 * @returns {null|{name: string, value: string, httpOnly: boolean, secure: boolean, sameSite: string, maxAge: number, expires: number}}
 *   maxAge is -1 when the cookie carries neither Max-Age nor Expires (a browser-session cookie).
 */
function parseSetCookie(line) {
  if (typeof line !== 'string' || line.length === 0 || line.length > 8192) return null;
  let end = line.indexOf(';');
  if (end === -1) end = line.length;
  const eq = line.indexOf('=');
  if (eq === -1 || eq > end) return null;
  const out = {
    name: line.slice(0, eq).trim(), value: line.slice(eq + 1, end).trim(),
    httpOnly: false, secure: false, sameSite: '', maxAge: -1, expires: 0
  };
  if (out.name.length === 0 || out.name.length > 256) return null;
  let start = end + 1;
  let seen = 0;
  while (start < line.length && seen < 24) {
    seen++;
    let stop = line.indexOf(';', start);
    if (stop === -1) stop = line.length;
    const part = line.slice(start, stop).trim();
    start = stop + 1;
    const split = part.indexOf('=');
    const key = (split === -1 ? part : part.slice(0, split)).trim();
    if (!ATTRIBUTE.test(key)) continue;
    const value = split === -1 ? '' : part.slice(split + 1).trim();
    const lower = key.toLowerCase();
    if (lower === 'httponly') out.httpOnly = true;
    else if (lower === 'secure') out.secure = true;
    else if (lower === 'samesite') out.sameSite = value.toLowerCase().slice(0, 16);
    else if (lower === 'max-age') { const n = Number(value); if (isFinite(n)) out.maxAge = n * 1000; }
    else if (lower === 'expires') { const t = Date.parse(value); if (!isNaN(t)) out.expires = t; }
  }
  return out;
}

/** Is this cookie the one a session rides on? */
function isSessionCookie(name) { return SESSION_COOKIE.test(name); }

/** A cookie being deleted carries no session: an empty value, or an expiry in the past. */
function isDeletion(cookie, now) {
  return cookie.value.length === 0 || cookie.maxAge === 0 || (cookie.expires !== 0 && cookie.expires <= now);
}

/**
 * Attributes a session cookie leaves without.
 * @returns {string} '' when nothing is missing, else a list such as "HttpOnly, SameSite"
 */
function missingAttributes(cookie, secureRequest) {
  let out = '';
  if (!cookie.httpOnly) out = 'HttpOnly';
  if (cookie.sameSite === '') out = out === '' ? 'SameSite' : out + ', SameSite';
  if (secureRequest && !cookie.secure) out = out === '' ? 'Secure' : out + ', Secure';
  return out;
}

/**
 * How long a session cookie asks to live, in milliseconds. -1 for a cookie that ends with
 * the browser session.
 */
function lifetime(cookie, now) {
  if (cookie.maxAge >= 0) return cookie.maxAge;
  if (cookie.expires !== 0) return cookie.expires - now;
  return -1;
}

/**
 * Why a session identifier would be guessable, or '' when nothing says it is.
 * The value itself is never part of the answer.
 */
function weakIdentifier(value, minLength) {
  if (value.length < minLength) return 'only ' + value.length + ' characters';
  if (DIGITS.test(value)) return 'decimal counter';
  // An identifier that is a readable string (or base64 of one) is derived from something,
  // not drawn at random: "user:42", "YWxpY2VAZXhhbXBsZS5jb20=".
  if (value.indexOf('@') !== -1) return 'carries an address';
  if (value.length <= 256 && /^[A-Za-z0-9+/=_-]{8,256}$/.test(value)) {
    let decoded = '';
    try { decoded = Buffer.from(value, 'base64').toString('utf8'); } catch (_) { decoded = ''; }
    if (decoded.length >= 4 && PRINTABLE.test(decoded) && (decoded.indexOf('@') !== -1 || decoded.indexOf(':') !== -1 || decoded.indexOf('|') !== -1)) {
      return 'readable once decoded';
    }
  }
  return '';
}

/** The session cookies of a response, parsed. */
function outgoing(header) {
  const list = header === undefined || header === null ? [] : (Array.isArray(header) ? header : [header]);
  const out = [];
  for (let i = 0; i < list.length && i < 24; i++) {
    const c = parseSetCookie(String(list[i]));
    if (c !== null) out.push(c);
  }
  return out;
}

module.exports = { parseSetCookie, isSessionCookie, isDeletion, missingAttributes, lifetime, weakIdentifier, outgoing };
