'use strict';

/**
 * What can be read from a bearer or cookie token without holding any key.
 *
 * Nothing here verifies a signature: the package does not know the application's keys. It
 * reads only the parts of a compact JWS or JWE that are plain base64url, and decides from
 * them whether the value is one that can never be valid whatever the key is - a header that
 * says `alg: none`, a header that brings its own key, a value that is not a token at all.
 * Those are refused. Everything that merely looks wrong (an expired token, a token in the
 * query string) is reported, because an application may well have a reason for it.
 *
 * Token values never leave this file: what is returned describes the token, it never
 * contains it.
 */

const { SESSION_COOKIE } = require('../core/request');

/** Query and body parameters that normally carry a credential. */
const CREDENTIAL_PARAM = /^(?:access[_-]?token|id[_-]?token|refresh[_-]?token|session[_-]?token|token|jwt|auth|authorization|api[_-]?key|apikey|secret|session|sessionid|sid|password|passwd|pwd)$/i;

/** Headers of a compact token that carry a key the sender chose. */
const EMBEDDED_KEY = ['jku', 'jwk', 'x5u', 'x5c'];

const MAX_SEGMENTS = 6;

/**
 * Credential values that are not credentials: what a scanner sends, what a sample file ships
 * with, what an unset environment variable leaves behind. No secret has ever been one of these,
 * so a request presenting one cannot be a client whose key merely expired.
 */
const PLACEHOLDER_VALUE = new Set(['null', 'undefined', 'nil', 'none', 'true', 'false', 'nan',
  'changeme', 'change-me', 'change_me', 'test', 'testing', 'example', 'placeholder', 'dummy', 'todo', 'string',
  'secret', 'password', 'token', 'key', 'apikey', 'api_key', 'api-key', 'your_api_key', 'your-api-key', 'yourapikey',
  'xxx', 'xxxx', 'xxxxx']);

/** Authorization schemes whose credential is one opaque value the sender chose. */
const OPAQUE_SCHEME = new Set(['bearer', 'token', 'jwt', 'key', 'apikey', 'api-key']);

/** The run of one repeated character at the end of a value, and the length of what comes before it. */
const REDACTION_RUN = 6;
const REDACTION_HEAD = 8;

/**
 * The inside of a template placeholder: a variable name and nothing else. Markup and a payload
 * between angle brackets are injections for the rules to judge, not unfilled templates.
 */
function isTemplateName(v, from, to) {
  if (to - from === 0 || to - from > 64) return false;
  for (let i = from; i < to; i++) {
    const c = v.charCodeAt(i);
    if ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) ||
      c === 45 /* - */ || c === 95 /* _ */ || c === 46 /* . */ || c === 32 /* space */) continue;
    return false;
  }
  return true;
}

/**
 * Is this credential one that can never be valid, whatever the application's keys are?
 *
 * Three shapes, each exact: a literal from the closed list above, a template that was never
 * filled in (`<api-key>`, `${API_KEY}`), and a redacted key, where everything after a short
 * vendor prefix is one character repeated - `sk_live_xxxxxxxxxxxx`, `AKIAxxxxxxxx`. A key
 * carrying that little entropy was copied out of documentation or a redacted log, never
 * issued. An absent header is not a placeholder; an empty one is, so the caller must only
 * ask about headers the request actually sent.
 *
 * @param {string} value the header value, scheme and all
 * @returns {string} why it cannot be valid, or '' when it may be a real credential
 */
function placeholderKey(value) {
  let v = value.trim();
  const space = v.indexOf(' ');
  const opener = v.charCodeAt(0);
  let scheme = '';
  if (space !== -1 && opener !== 60 /* < */ && opener !== 36 /* $ */) {
    // Basic, Digest, Negotiate and the signed AWS schemes carry structure, not one chosen value.
    scheme = v.slice(0, space).toLowerCase();
    if (!OPAQUE_SCHEME.has(scheme)) return '';
    v = v.slice(space + 1).trim();
  }
  if (v.length === 0) return 'is empty';
  const n = v.length;
  const first = v.charCodeAt(0);
  const lastChar = v.charCodeAt(n - 1);
  if (n >= 3 && first === 60 /* < */ && lastChar === 62 /* > */ && isTemplateName(v, 1, n - 1)) return 'is an unfilled template';
  if (n >= 4 && first === 36 /* $ */ && v.charCodeAt(1) === 123 /* { */ && lastChar === 125 /* } */ && isTemplateName(v, 2, n - 1)) return 'is an unfilled template';
  if (v.indexOf(' ') !== -1) return ''; // several words are not one opaque credential
  const lower = n <= 32 ? v.toLowerCase() : '';
  if (lower !== '' && PLACEHOLDER_VALUE.has(lower)) return 'is the placeholder "' + v + '"';
  if (scheme === '' && lower !== '' && OPAQUE_SCHEME.has(lower)) return 'names a scheme and carries no credential';
  let run = 1;
  while (run < n && v.charCodeAt(n - 1 - run) === lastChar) run++;
  if (run >= REDACTION_RUN && n - run <= REDACTION_HEAD) return 'is a redacted key: ' + run + ' repetitions of one character';
  return '';
}

/**
 * The two halves of a Basic credential.
 *
 * Only the first `maxChars` characters of the encoded value are decoded: everything that has
 * to look at a password must stay bounded, and no server accepts a longer one.
 * @returns {{user: string, pass: string}|null} null when the header is not a Basic credential
 */
function basicCredential(value, maxChars) {
  if (value.length < 7 || (value.charCodeAt(0) | 32) !== 98 /* b */) return null;
  if (value.slice(0, 6).toLowerCase() !== 'basic ') return null;
  let encoded = value.slice(6).trim();
  if (encoded.length === 0) return null;
  const cap = maxChars - (maxChars % 4);
  if (encoded.length > cap) encoded = encoded.slice(0, cap);
  const text = Buffer.from(encoded, 'base64').toString('utf8');
  if (text.length === 0) return null;
  const colon = text.indexOf(':');
  return colon === -1 ? { user: text, pass: '' } : { user: text.slice(0, colon), pass: text.slice(colon + 1) };
}

/** base64url, with nothing else in it. */
function isBase64Url(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 45 || c === 95) continue;
    return false;
  }
  return true;
}

/** The dot positions of a compact token, at most MAX_SEGMENTS - 1 of them. */
function dots(token) {
  const out = [];
  let at = token.indexOf('.');
  while (at !== -1 && out.length < MAX_SEGMENTS) {
    out.push(at);
    at = token.indexOf('.', at + 1);
  }
  return out;
}

function decodeJson(segment) {
  if (segment.length === 0 || segment.length > 8192 || !isBase64Url(segment)) return undefined;
  let text;
  try { text = Buffer.from(segment, 'base64url').toString('utf8'); } catch (_) { return undefined; }
  if (text.length === 0 || text.charCodeAt(0) !== 123 /* { */) return undefined;
  try {
    const v = JSON.parse(text);
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? v : undefined;
  } catch (_) { return undefined; }
}

/** Does this value look like a compact token at all? One comparison, so it can gate the hot path. */
function looksLikeToken(value) {
  return value.length > 20 && value.charCodeAt(0) === 101 /* e */ && value.startsWith('eyJ') && value.indexOf('.') !== -1;
}

/**
 * Read what a compact token says about itself.
 * @param {string} token
 * @param {number} maxLength values longer than this are not inspected
 * @returns {null|{problem: string, alg: string, embedded: string, kid: string, exp: number, nbf: number, sub: string, jwe: boolean}}
 *   null when the value is not a compact token. `problem` is '' when nothing is wrong with
 *   the shape: 'segments', 'header', 'alg', 'payload' or 'signature'.
 */
function inspect(token, maxLength) {
  if (!looksLikeToken(token) || token.length > maxLength) return null;
  const facts = { problem: '', alg: '', embedded: '', kid: '', exp: 0, nbf: 0, sub: '', jwe: false };
  const at = dots(token);
  const header = decodeJson(token.slice(0, at[0]));
  if (header === undefined) { facts.problem = 'header'; return facts; }
  if (typeof header.alg !== 'string' || header.alg.length === 0 || header.alg.length > 32) { facts.problem = 'alg'; return facts; }
  facts.alg = header.alg;
  if (typeof header.kid === 'string' && header.kid.length <= 128) facts.kid = header.kid;
  for (let i = 0; i < EMBEDDED_KEY.length; i++) {
    if (header[EMBEDDED_KEY[i]] !== undefined) { facts.embedded = EMBEDDED_KEY[i]; return facts; }
  }
  facts.jwe = typeof header.enc === 'string' && at.length === 4;
  // A signed token has three segments, an encrypted one five. Anything else is not a token.
  if (!facts.jwe && at.length !== 2) { facts.problem = 'segments'; return facts; }
  if (facts.jwe) return facts;
  const payloadSeg = token.slice(at[0] + 1, at[1]);
  const signature = token.slice(at[1] + 1);
  if (signature.length === 0 || !isBase64Url(signature)) facts.problem = 'signature';
  const payload = decodeJson(payloadSeg);
  if (payload === undefined) { facts.problem = 'payload'; return facts; }
  if (typeof payload.exp === 'number' && isFinite(payload.exp)) facts.exp = payload.exp;
  if (typeof payload.nbf === 'number' && isFinite(payload.nbf)) facts.nbf = payload.nbf;
  if (typeof payload.sub === 'string' && payload.sub.length <= 256) facts.sub = payload.sub;
  return facts;
}

/**
 * The credential-shaped values a request carries in its URL.
 * @returns {Array<{name: string, kind: string, length: number}>} never the values themselves
 */
function urlCredentials(query, limit) {
  const out = [];
  if (query.length === 0) return out;
  let start = 0;
  while (start < query.length && out.length < limit) {
    let end = query.indexOf('&', start);
    if (end === -1) end = query.length;
    const eq = query.indexOf('=', start);
    if (eq !== -1 && eq < end) {
      const name = query.slice(start, eq);
      const value = query.slice(eq + 1, end);
      if (value.length >= 8) {
        if (CREDENTIAL_PARAM.test(name)) out.push({ name: name.slice(0, 40), kind: looksLikeToken(value) ? 'jwt' : 'credential', length: value.length });
        else if (looksLikeToken(value)) out.push({ name: name.slice(0, 40), kind: 'jwt', length: value.length });
      }
    }
    start = end + 1;
  }
  return out;
}

/** The session or credential cookies of a request, by name. */
function credentialCookies(cookieMap, limit) {
  const out = [];
  for (const [name, value] of cookieMap) {
    if (out.length >= limit) break;
    if (value.length >= 8 && SESSION_COOKIE.test(name)) out.push([name, value]);
  }
  return out;
}

module.exports = { inspect, looksLikeToken, urlCredentials, credentialCookies, isBase64Url, placeholderKey, basicCredential, CREDENTIAL_PARAM };
