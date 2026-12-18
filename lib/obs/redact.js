'use strict';

/**
 * Take the secrets out of anything that is about to be written down.
 *
 * A security event describes a request that was refused, and attacks are often sent with a
 * real token attached. What goes into the log is therefore the category of the secret and a
 * keyed hash of it, never the value: an operator can still tell two occurrences apart and
 * tie them to a session, and the log is not a credential store.
 *
 * Every pattern here is linear: bounded quantifiers, no nesting, no class that can overlap
 * with what follows it.
 */

const crypto = require('node:crypto');

const PATTERNS = [
  // name=value in a query string or form body. The name may carry a prefix of its own
  // ("new_password", "user.token") and may be bracketed ("user[password]"), so the boundary is
  // "not a name character", not \b - "_" is a word character and \b would never see it.
  { kind: 'param', re: /(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,24}[_.-])?(?:access_?token|id_?token|refresh_?token|token|api[_-]?key|apikey|secret|client_?secret|password|passwd|pwd|pass|auth|authorization|session|sessionid|sid|signature|sig|code|otp|private_?key)\]?=([^&#\s"']{4,400})/gi, group: 1 },
  // JSON "password": "..." and friends
  { kind: 'field', re: /"(?:access_?token|id_?token|refresh_?token|token|api[_-]?key|apikey|secret|client_?secret|password|passwd|pwd|authorization|session|signature|private_?key)"\s{0,4}:\s{0,4}"([^"\\]{4,400})"/gi, group: 1 },
  // name=value in a query string or form body, for names that mean a credential.
  // The value class stops only at "&" and white space: a password that holds a "#", a quote
  // or a space is still a password, and a class that excluded them left the whole value in
  // the log because the pattern then did not match at all.
  { kind: 'param', re: /\b(?:access_?token|id_?token|refresh_?token|token|api[_-]?key|apikey|secret|client_?secret|password|passwd|pwd|pass|auth|authorization|session|sessionid|sid|signature|sig|code|otp|private_?key)=([^&\s]{1,4000})/gi, group: 1 },
  // JSON "password": "..." and friends, including escaped characters inside the value
  { kind: 'field', re: /"(?:access_?token|id_?token|refresh_?token|token|api[_-]?key|apikey|secret|client_?secret|password|passwd|pwd|authorization|session|signature|private_?key)"\s{0,4}:\s{0,4}"((?:[^"\\]|\\.){1,4000})"/gi, group: 1 },
  // The password in a URL authority: https://admin:hunter2@host/
  { kind: 'url', re: /\b[a-z][a-z0-9+.-]{1,16}:\/\/[^\s/@:]{1,200}:([^\s/@]{1,200})(?=@)/gi, group: 1 },
  // Authorization header values
  { kind: 'bearer', re: /\b(?:bearer|basic|token)\s{1,3}([A-Za-z0-9._~+/=-]{8,800})/gi, group: 1 },
  // JSON web tokens anywhere
  { kind: 'jwt', re: /\beyJ[A-Za-z0-9_-]{4,800}\.[A-Za-z0-9_-]{4,800}\.[A-Za-z0-9_-]{0,800}/g, group: 0 },
  // Provider keys that announce themselves by their prefix
  { kind: 'key', re: /\b(?:sk-[A-Za-z0-9_-]{16,200}|ghp_[A-Za-z0-9]{16,200}|gho_[A-Za-z0-9]{16,200}|github_pat_[A-Za-z0-9_]{16,200}|xox[bpars]-[A-Za-z0-9-]{10,200}|npm_[A-Za-z0-9]{16,200}|AKIA[0-9A-Z]{10,20}|AIza[0-9A-Za-z_-]{20,40}|glpat-[A-Za-z0-9_-]{16,200})/g, group: 0 }
];

const COOKIE_NAME = /^[\w.-]{1,64}$/;

/** A short, stable, one-way name for a value. The key is per deployment, so it is not a lookup table. */
function tag(key, value) {
  return crypto.createHmac('sha256', key).update(value).digest('hex').slice(0, 8);
}

/**
 * Replace every credential-looking value in `text` with its category and a keyed hash.
 * @param {string|Buffer} key keying material, per deployment (guard.cfg.secret)
 * @param {string} text
 * @param {number} [max] cut the result to this length
 */
function redact(key, text, max) {
  if (typeof text !== 'string' || text === '') return '';
  let out = text;
  if (out.length > 4000) out = out.slice(0, 4000);
  for (const p of PATTERNS) {
    p.re.lastIndex = 0;
    out = out.replace(p.re, (match, captured) => {
      const value = p.group === 0 ? match : captured;
      if (value === undefined || value === '') return match;
      const marker = '[' + p.kind + ':' + tag(key, value) + ']';
      if (p.group === 0) return marker;
      // Keep whatever closed the value - a quote, an "@" - so the line stays readable.
      const at = match.lastIndexOf(value);
      return at === -1 ? marker : match.slice(0, at) + marker + match.slice(at + value.length);
    });
  }
  const limit = max === undefined ? 300 : max;
  return out.length > limit ? out.slice(0, limit) : out;
}

/** A URL with its query string replaced by the names of its parameters: values never reach the log. */
function safePath(url, max) {
  if (typeof url !== 'string' || url === '') return '';
  const cut = url.length > 1000 ? url.slice(0, 1000) : url;
  const q = cut.indexOf('?');
  const path = (q === -1 ? cut : cut.slice(0, q)).replace(/[\u0000-\u001f\u007f]/g, '');
  if (q === -1) return path.length > (max || 200) ? path.slice(0, max || 200) : path;
  const names = [];
  for (const part of cut.slice(q + 1).split('&', 20)) {
    const eq = part.indexOf('=');
    const name = (eq === -1 ? part : part.slice(0, eq)).replace(/[^\w.\[\]-]/g, '').slice(0, 32);
    if (name !== '' && !names.includes(name)) names.push(name);
  }
  const result = path + (names.length === 0 ? '?' : '?' + names.join('&') + '=');
  return result.length > (max || 200) ? result.slice(0, max || 200) : result;
}

/**
 * Headers worth keeping with a forensic sample, with credentials reduced to a keyed hash.
 * @param {string|Buffer} key
 * @param {object} headers
 * @param {number} [limit] how many headers to keep
 */
function safeHeaders(key, headers, limit) {
  // "__proto__" is a valid header name, and assigning it on a plain object is a silent no-op
  // that would drop the header from the record.
  const out = Object.create(null);
  if (headers === null || typeof headers !== 'object') return out;
  let n = 0;
  const max = limit === undefined ? 16 : limit;
  for (const name of Object.keys(headers)) {
    if (n >= max) break;
    const lower = name.toLowerCase();
    const raw = headers[name];
    const value = Array.isArray(raw) ? raw.join(', ') : String(raw === undefined ? '' : raw);
    if (lower === 'authorization' || lower === 'proxy-authorization') out[lower] = '[credential:' + tag(key, value) + ']';
    else if (lower === 'cookie' || lower === 'set-cookie') out[lower] = cookieNames(key, value);
    else out[lower] = redact(key, value, 200);
    n++;
  }
  return out;
}

/** "a=1; session=xyz" -> "a=[cookie:1a2b3c4d]; session=[cookie:9f8e7d6c]" */
function cookieNames(key, value) {
  const parts = value.split(';', 24);
  const out = [];
  for (const part of parts) {
    const s = part.trim();
    if (s === '') continue;
    const eq = s.indexOf('=');
    const name = eq === -1 ? s : s.slice(0, eq);
    const val = eq === -1 ? '' : s.slice(eq + 1);
    const safeName = COOKIE_NAME.test(name) ? name : 'cookie';
    out.push(safeName + (val === '' ? '' : '=[cookie:' + tag(key, val) + ']'));
  }
  return out.join('; ').slice(0, 300);
}

module.exports = { redact, safePath, safeHeaders, tag };
