'use strict';

const crypto = require('crypto');

const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

const DURATION_UNITS = { ms: 1, s: 1000, m: 60000, h: 3600000, d: 86400000 };

/** Accepts a number of milliseconds or a string such as "500ms", "10s", "5m", "1h", "7d". */
function parseDuration(v, fallback) {
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0) return v;
  if (typeof v === 'string') {
    const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?$/i.exec(v.trim());
    if (m) return parseFloat(m[1]) * DURATION_UNITS[(m[2] || 'ms').toLowerCase()];
  }
  if (v === undefined || v === null) return fallback;
  throw new TypeError('ironwall: invalid duration ' + JSON.stringify(v));
}

const BYTE_UNITS = { b: 1, kb: 1024, mb: 1048576, gb: 1073741824 };

/** Accepts a number of bytes or a string such as "100kb", "1mb". */
function parseBytes(v, fallback) {
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0) return Math.floor(v);
  if (typeof v === 'string') {
    const m = /^(\d+(?:\.\d+)?)\s*(b|kb|mb|gb)?$/i.exec(v.trim());
    if (m) return Math.floor(parseFloat(m[1]) * BYTE_UNITS[(m[2] || 'b').toLowerCase()]);
  }
  if (v === undefined || v === null) return fallback;
  throw new TypeError('ironwall: invalid size ' + JSON.stringify(v));
}

const CMP_KEY = crypto.randomBytes(32);

/** Constant-time string comparison that does not leak the length of either side. */
function safeEqual(a, b) {
  const ha = crypto.createHmac('sha256', CMP_KEY).update(String(a)).digest();
  const hb = crypto.createHmac('sha256', CMP_KEY).update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

const LOG_UNSAFE = /[\x00-\x1f\x7f\u0085\u2028\u2029\u001b]/g;

/** Make an attacker-controlled string safe to write to a log line: no line breaks, no terminal escapes, bounded length. */
function logSafe(s, max) {
  let v = typeof s === 'string' ? s : String(s);
  const limit = max || 200;
  if (v.length > limit) v = v.slice(0, limit) + '…';
  return v.replace(LOG_UNSAFE, '?');
}

/**
 * A path matcher from a string, a RegExp, a function or an array of those.
 * A string matches the path itself and everything below it ("/admin" matches "/admin" and "/admin/users");
 * a trailing "*" makes it a plain prefix. Strings are compared without regard to case, because most
 * routers treat "/Login" and "/login" as the same route. Matchers are called as (path, lowerCasedPath).
 */
function compileMatcher(spec) {
  if (spec === undefined || spec === null) return null;
  if (typeof spec === 'function') return spec;
  if (spec instanceof RegExp) {
    if (spec.global || spec.sticky) throw new TypeError('ironwall: path patterns must not use the g or y flag');
    return (p) => spec.test(p);
  }
  if (typeof spec === 'string') {
    const s = spec.toLowerCase();
    if (s.endsWith('*')) {
      const pre = s.slice(0, -1);
      return (p, pl) => (pl === undefined ? p.toLowerCase() : pl).startsWith(pre);
    }
    const slash = s.endsWith('/');
    return (p, pl) => {
      const x = pl === undefined ? p.toLowerCase() : pl;
      return x === s || (x.startsWith(s) && (slash || x.charCodeAt(s.length) === 47));
    };
  }
  if (Array.isArray(spec)) {
    const parts = spec.map(compileMatcher).filter(Boolean);
    if (parts.length === 0) return null;
    return (p, pl) => { for (let i = 0; i < parts.length; i++) if (parts[i](p, pl)) return true; return false; };
  }
  throw new TypeError('ironwall: unsupported path pattern ' + String(spec));
}

/** Host matcher: exact names and "*.example.com" wildcards (which also match the bare domain's subdomains only). */
function compileHostMatcher(list) {
  const exact = new Set();
  const suffixes = [];
  for (const raw of list) {
    const h = String(raw).trim().toLowerCase().replace(/\.$/, '');
    if (!h) continue;
    if (h.startsWith('*.')) suffixes.push(h.slice(1)); else exact.add(h);
  }
  return (host) => {
    if (exact.has(host)) return true;
    for (let i = 0; i < suffixes.length; i++) if (host.endsWith(suffixes[i]) && host.length > suffixes[i].length) return true;
    return false;
  };
}

/** FNV-1a over the UTF-16 units of a string, as an unsigned 32-bit number. */
function fnv1a(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return h >>> 0;
}

/**
 * Drop a trailing run of one character.
 *
 * `s.replace(/x+$/, '')` is quadratic when the string holds long runs that do not reach the
 * end - the engine restarts the run at every position - and these strings come from requests.
 * One backward pass cannot do that.
 * @param {string} s
 * @param {string} ch a single character
 * @returns {string}
 */
function trimEnd(s, ch) {
  let end = s.length;
  while (end > 0 && s[end - 1] === ch) end--;
  return end === s.length ? s : s.slice(0, end);
}

/**
 * Drop trailing characters that are not an ASCII lower-case letter or digit.
 * The linear form of `s.replace(/[^a-z0-9]+$/, '')`.
 * @param {string} s
 * @returns {string}
 */
function trimEndToAlnum(s) {
  let end = s.length;
  while (end > 0) {
    const c = s.charCodeAt(end - 1);
    if ((c >= 97 && c <= 122) || (c >= 48 && c <= 57)) break;
    end--;
  }
  return end === s.length ? s : s.slice(0, end);
}

/** "a+b%20c" as the application's form parser will read it. Never throws. */
function decodeForm(value) {
  let s = value.indexOf('+') === -1 ? value : value.replace(/\+/g, ' ');
  if (s.indexOf('%') !== -1) { try { s = decodeURIComponent(s); } catch (_) { /* keep as received */ } }
  return s;
}

module.exports = { decodeForm, fnv1a, hasOwn, parseDuration, parseBytes, safeEqual, logSafe, compileMatcher, compileHostMatcher, trimEnd, trimEndToAlnum };
