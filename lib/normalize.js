'use strict';

/**
 * Input normalisation.
 *
 * Attack payloads are routinely hidden behind layers of encoding. Every value
 * the engine inspects is first reduced to canonical forms:
 *
 *   raw   the value as received (case preserved)
 *   d1    fully decoded and lower-cased, control characters preserved
 *   norm  d1 with control characters and all Unicode spaces collapsed to one space
 *
 * Further variants (`sql`, `nows`, `jn`) are derived lazily, only for values
 * that contain the trigger characters that make them relevant.
 *
 * Every transformation here is linear in the input length. No regular
 * expression in this file can backtrack super-linearly.
 */

const F_NUL = 1;        // a NUL byte was present (raw or encoded)
const F_OVERLONG = 2;   // overlong UTF-8 encoding, never produced by legitimate clients
const F_CRLF = 4;       // CR or LF present after decoding
const F_MULTI = 8;      // more than one round of decoding changed the value
const F_NONASCII = 16;  // non-ASCII characters present
const F_BIDI = 32;      // bidirectional override / isolate controls present
const F_TAGCHARS = 64;  // Unicode tag block (invisible ASCII smuggling)
// Decoding was still changing the value when the round limit was reached, so what the rules see
// is not what a consumer that keeps decoding will see. Nothing a browser or an HTTP client sends
// is still encoded after four rounds.
const F_UNDECODED = 128;

const NEEDS_DECODE = /[%&\\]|[^\x20-\x7e]/;
const NON_ASCII = /[^\x00-\x7f]/;
const PCT_RUN = /(?:%[0-9a-fA-F]{2})+/g;
// IIS-style %u escapes, either case: the guard below looks for both, and a consumer that
// decodes "%U003C" would otherwise see a tag this never normalised.
const PCT_U = /%u([0-9a-fA-F]{4})/gi;
const ENTITY = /&(?:#(?:x([0-9a-f]{1,6})|(\d{1,7}))|([a-z]{2,8}));?/gi;
const JS_ESC = /\\(?:u\{([0-9a-f]{1,6})\}|u([0-9a-f]{4})|x([0-9a-f]{2}))/gi;
// Shell quoting that splits a word without changing what the shell runs: a line continuation,
// a backslash before an ordinary character, and a quote between two word characters.
// "c''url", "c'u'rl", "c\url" and "\c\u\r\l" all start curl.
const SHELL_JOIN = /\\\r?\n|\\(?=[A-Za-z0-9._/-])|(?<=[A-Za-z0-9._/-])['"]+(?=[A-Za-z0-9._/-])/g;
const SHELL_SPLIT_CHARS = /[\\'"]/;
const ZERO_WIDTH = /[\u200b-\u200d\u2060\ufeff\u00ad]/g;
const TYPO_SQUOTE = /[\u2018\u2019\u201a\u201b\u02bc\u02b9\u2032\uff07]/g;
const TYPO_DQUOTE = /[\u201c\u201d\u201e\u201f\u2033\uff02]/g;
const TYPO_SLASH = /[\u2044\u2215\u29f8]/g;
// Latin small capitals: no keyboard produces them and NFKC leaves them alone, so they are used to
// spell a keyword that a best-fit conversion further down the stack turns back into ASCII.
const SMALL_CAPS = /[\u1d00\u0299\u1d04\u1d05\u1d07\ua730\u0262\u029c\u026a\u1d0a\u1d0b\u029f\u1d0d\u0274\u1d0f\u1d18\u01eb\u0280\ua731\u1d1b\u1d1c\u1d20\u1d21\u028f\u1d22]/g;
const SMALL_CAPS_MAP = {
  '\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd', '\u1d07': 'e', '\ua730': 'f', '\u0262': 'g', '\u029c': 'h',
  '\u026a': 'i', '\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l', '\u1d0d': 'm', '\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p',
  '\u01eb': 'q', '\u0280': 'r', '\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u', '\u1d20': 'v', '\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z'
};
const NEEDS_COLLAPSE = /[\x00-\x1f\x7f\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]|  |^ | $/;
const COLLAPSE = /[\x00-\x20\x7f\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/g;
const ALL_WS = /[\x00-\x20\x7f]+/g;
const BIDI = /[\u202a-\u202e\u2066-\u2069]/;
const TAGCHARS = /\udb40[\udc00-\udc7f]/;

const NAMED = {
  lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", colon: ':', lpar: '(', rpar: ')',
  tab: '\t', newline: '\n', nbsp: ' ', sol: '/', bsol: '\\', semi: ';', comma: ',',
  period: '.', equals: '=', num: '#', dollar: '$', lbrace: '{', rbrace: '}', lcub: '{',
  rcub: '}', lsqb: '[', rsqb: ']', lbrack: '[', rbrack: ']', grave: '`', percnt: '%',
  excl: '!', quest: '?', plus: '+', ast: '*', midast: '*', hyphen: '-', dash: '-',
  vert: '|', verbar: '|', lowbar: '_', commat: '@', hat: '^', tilde: '~'
};

function isCont(b) { return (b & 0xc0) === 0x80; }

/** Decode one run of %XX escapes. Repairs overlong sequences so that the hidden character is visible. */
function decodeRun(run, st) {
  const bytes = Buffer.from(run.replace(/%/g, ''), 'hex');
  let dirty = false;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0) { st.flags |= F_NUL; continue; }
    if (b < 0xc0) continue;
    if ((b === 0xc0 || b === 0xc1) && i + 1 < bytes.length && isCont(bytes[i + 1])) { dirty = true; break; }
    if (b === 0xe0 && i + 2 < bytes.length && bytes[i + 1] >= 0x80 && bytes[i + 1] <= 0x9f && isCont(bytes[i + 2])) { dirty = true; break; }
    if (b === 0xf0 && i + 3 < bytes.length && bytes[i + 1] >= 0x80 && bytes[i + 1] <= 0x8f && isCont(bytes[i + 2]) && isCont(bytes[i + 3])) { dirty = true; break; }
  }
  if (!dirty) return bytes.toString('utf8');
  st.flags |= F_OVERLONG;
  const out = [];
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if ((b === 0xc0 || b === 0xc1) && i + 1 < bytes.length && isCont(bytes[i + 1])) {
      out.push(((b & 0x1f) << 6) | (bytes[i + 1] & 0x3f)); i += 1; continue;
    }
    if (b === 0xe0 && i + 2 < bytes.length && bytes[i + 1] >= 0x80 && bytes[i + 1] <= 0x9f && isCont(bytes[i + 2])) {
      const cp = ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f);
      if (cp < 0x80) out.push(cp); else out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
      i += 2; continue;
    }
    if (b === 0xf0 && i + 3 < bytes.length && bytes[i + 1] >= 0x80 && bytes[i + 1] <= 0x8f && isCont(bytes[i + 2]) && isCont(bytes[i + 3])) {
      const cp = ((bytes[i + 1] & 0x3f) << 12) | ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f);
      if (cp < 0x80) out.push(cp);
      else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
      else out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      i += 3; continue;
    }
    out.push(b);
  }
  return Buffer.from(out).toString('utf8');
}

function pctDecode(s, st) {
  if (s.indexOf('%') === -1) return s;
  let r = s.replace(PCT_RUN, (run) => decodeRun(run, st));
  if (r.indexOf('%u') !== -1 || r.indexOf('%U') !== -1) {
    r = r.replace(PCT_U, (m, h) => {
      const c = parseInt(h, 16);
      if (c === 0) { st.flags |= F_NUL; return ' '; }
      return String.fromCharCode(c);
    });
  }
  return r;
}

function entDecode(s, st) {
  if (s.indexOf('&') === -1) return s;
  return s.replace(ENTITY, (m, hx, dec, name) => {
    if (name !== undefined) {
      const v = NAMED[name.toLowerCase()];
      return v === undefined ? m : v;
    }
    const cp = hx !== undefined ? parseInt(hx, 16) : parseInt(dec, 10);
    if (cp === 0) { st.flags |= F_NUL; return ' '; }
    if (!(cp > 0 && cp <= 0x10ffff) || (cp >= 0xd800 && cp <= 0xdfff)) return ' ';
    return String.fromCodePoint(cp);
  });
}

function jsUnescape(s, st) {
  if (s.indexOf('\\') === -1) return s;
  return s.replace(JS_ESC, (m, a, b, c) => {
    const cp = parseInt(a !== undefined ? a : (b !== undefined ? b : c), 16);
    if (cp === 0) { st.flags |= F_NUL; return ' '; }
    if (!(cp > 0 && cp <= 0x10ffff) || (cp >= 0xd800 && cp <= 0xdfff)) return ' ';
    return String.fromCodePoint(cp);
  });
}

function deepDecode(s, st) {
  let cur = s;
  let round = 0;
  for (; round < 4; round++) {
    // Order follows the real pipeline, outermost layer first: a URL escape wraps a string
    // literal, which wraps markup. Decoding entities first lets "&#1\u00324;" eat the digit
    // written as an escape and turn "&#124;" into noise, which is how a pipe gets through.
    let next = pctDecode(cur, st);
    next = jsUnescape(next, st);
    next = entDecode(next, st);
    if (next === cur) break;
    if (round > 0) st.flags |= F_MULTI;
    cur = next;
  }
  // The loop ran out rather than settling: another round would still have changed it.
  if (round === 4) st.flags |= F_UNDECODED;
  if (NON_ASCII.test(cur)) {
    st.flags |= F_NONASCII;
    if (BIDI.test(cur)) st.flags |= F_BIDI;
    if (TAGCHARS.test(cur)) st.flags |= F_TAGCHARS;
    cur = cur.normalize('NFKC')
      .replace(ZERO_WIDTH, '')
      .replace(TYPO_SQUOTE, "'")
      .replace(TYPO_DQUOTE, '"')
      .replace(TYPO_SLASH, '/')
      .replace(SMALL_CAPS, (c) => SMALL_CAPS_MAP[c]);
  }
  if (cur.indexOf('\0') !== -1) st.flags |= F_NUL;
  return cur;
}

/** Remove SQL block comments in linear time. MySQL "executable" comments keep their body. */
function stripSqlComments(s) {
  let i = s.indexOf('/*');
  if (i === -1) return s;
  let out = '';
  let pos = 0;
  while (i !== -1) {
    out += s.slice(pos, i) + ' ';
    const end = s.indexOf('*/', i + 2);
    if (end === -1) { pos = i + 2; break; }
    if (s.charCodeAt(i + 2) === 33 /* ! */) {
      // /*!50000 union */  => the body is executed by MySQL
      let b = i + 3;
      while (b < end && s.charCodeAt(b) >= 48 && s.charCodeAt(b) <= 57) b++;
      out += s.slice(b, end) + ' ';
    }
    pos = end + 2;
    i = s.indexOf('/*', pos);
  }
  out += s.slice(pos);
  return out.replace(COLLAPSE, ' ').trim();
}

/**
 * Remove SQL block comments without putting anything in their place, so that a keyword split by
 * one ("UNI/**\/ON", "O/*x*\/R") is whole again. The databases themselves do not read it that
 * way - a comment separates tokens - but a filter that only reads it their way is bypassed by
 * putting a comment inside a keyword, which is why this reading is tried as well.
 */
function joinSqlComments(s) {
  let i = s.indexOf('/*');
  if (i === -1) return s;
  let out = '';
  let pos = 0;
  while (i !== -1) {
    out += s.slice(pos, i);
    const end = s.indexOf('*/', i + 2);
    if (end === -1) { pos = i + 2; break; }
    pos = end + 2;
    i = s.indexOf('/*', pos);
  }
  return out + s.slice(pos);
}

/**
 * Remove SQL block comments the way PostgreSQL reads them: nested. Returns null when the value
 * has no nested comment or the nesting never closes (then the flat reading is the only one).
 */
function stripNestedSqlComments(s) {
  let out = '';
  let pos = 0;
  let depth = 0;
  let nested = false;
  const n = s.length;
  for (let i = 0; i < n - 1; i++) {
    const c = s.charCodeAt(i);
    if (c === 47 /* / */ && s.charCodeAt(i + 1) === 42 /* * */) {
      if (depth === 0) out += s.slice(pos, i) + ' ';
      else nested = true;
      depth++;
      i++;
    } else if (c === 42 && s.charCodeAt(i + 1) === 47 && depth > 0) {
      depth--;
      i++;
      if (depth === 0) pos = i + 1;
    }
  }
  if (!nested || depth !== 0) return null;
  return (out + s.slice(pos)).replace(COLLAPSE, ' ').trim();
}

/**
 * Remove SQL line comments ("--" or "#" up to the line break) in linear time. A comment that runs
 * to the end of the value is kept: that is truncation, and the rules for it need to see the marker.
 */
function stripSqlLineComments(s) {
  let out = '';
  let pos = 0;
  let dash = s.indexOf('--');
  let hash = s.indexOf('#');
  let lf = -1;
  let cr = -1;
  for (;;) {
    const i = dash === -1 ? hash : (hash === -1 ? dash : Math.min(dash, hash));
    if (i === -1) break;
    if (lf !== -1 && lf < i) lf = -1;
    if (cr !== -1 && cr < i) cr = -1;
    if (lf === -1) lf = s.indexOf('\n', i);
    if (cr === -1) cr = s.indexOf('\r', i);
    const end = lf === -1 ? cr : (cr === -1 ? lf : Math.min(lf, cr));
    if (end === -1) break;
    out += s.slice(pos, i) + ' ';
    pos = end + 1;
    if (dash !== -1 && dash < pos) dash = s.indexOf('--', pos);
    if (hash !== -1 && hash < pos) hash = s.indexOf('#', pos);
  }
  return pos === 0 ? s : out + s.slice(pos);
}

const LK_CASE = /\$\{\s*(?:lower|upper)\s*:\s*([^${}]{0,64})\}/g;
const LK_DEFAULT = /\$\{[^${}]{0,64}?:-([^${}]{0,64})\}/g;
const LK_DATE = /\$\{\s*date\s*:\s*['"]?([^${}'"]{0,16})['"]?\}/g;
const LK_EMPTY = /\$\{\s*(?:env|sys|main|ctx|bundle|sd|map|k8s|docker|spring|web|marker|event|log4j)\s*:[^${}:]{0,64}\}/g;

/** Resolve nested Log4j-style lookups used to disguise "${jndi:...}". */
function unwrapLookups(s) {
  let cur = s;
  for (let i = 0; i < 8; i++) {
    const next = cur.replace(LK_CASE, '$1').replace(LK_DEFAULT, '$1').replace(LK_DATE, '$1').replace(LK_EMPTY, '');
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

class Normalized {
  constructor(raw, d1, norm, flags) {
    this.raw = raw;
    this.d1 = d1;
    this.norm = norm;
    this.flags = flags;
    this._sql = undefined;
    this._sqln = undefined;
    this._shj = undefined;
    this._nows = undefined;
    this._jn = undefined;
    this._rawd = undefined;
  }
  /** raw with one round of percent-decoding and the case kept, for case-sensitive markers such as base64. */
  get rawd() {
    if (this._rawd === undefined) {
      const r = this.raw;
      if (r.indexOf('%') === -1) this._rawd = r;
      else {
        try { this._rawd = decodeURIComponent(r); } catch (_) {
          this._rawd = r.replace(/%([0-9a-fA-F]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
        }
      }
    }
    return this._rawd;
  }
  /** norm with SQL comments removed (block comments, and line comments that end inside the value), or null when identical to norm. */
  get sql() {
    if (this._sql === undefined) {
      let v = this.norm;
      if ((this.flags & F_CRLF) !== 0 && (v.indexOf('--') !== -1 || v.indexOf('#') !== -1)) {
        const d = stripSqlLineComments(this.d1);
        if (d !== this.d1) v = d.replace(COLLAPSE, ' ').trim();
      }
      if (v.indexOf('/*') !== -1) v = stripSqlComments(v);
      this._sql = v === this.norm ? null : v;
    }
    return this._sql;
  }
  /** norm with block comments removed and the text closed up, or null when nothing changes. */
  get sqlj() {
    if (this._sqlj === undefined) {
      const v = this.norm;
      if (v.indexOf('/*') === -1) this._sqlj = null;
      else {
        const joined = joinSqlComments(v);
        this._sqlj = joined === v || joined === this.sql ? null : joined;
      }
    }
    return this._sqlj;
  }
  /** norm with nested block comments removed as one comment each, or null when there are none. */
  get sqln() {
    if (this._sqln === undefined) {
      const at = this.norm.indexOf('/*');
      this._sqln = at === -1 || this.norm.indexOf('/*', at + 2) === -1 ? null : stripNestedSqlComments(this.norm);
    }
    return this._sqln;
  }
  /**
   * d1 with the quoting that splits a shell word closed up, or null when there is none.
   *
   * The command rules key on a command name, and a shell joins a name its author wrote in
   * pieces: `c""url`, `c'u'rl` and `\c\u\r\l` all run curl, and none of them contains the
   * string "curl". This is the shell's equivalent of `sqlj`, which does the same for a comment
   * written inside a keyword.
   */
  get shj() {
    if (this._shj === undefined) {
      const v = this.d1;
      if (!SHELL_SPLIT_CHARS.test(v)) this._shj = null;
      else {
        const joined = v.replace(SHELL_JOIN, '');
        this._shj = joined === v ? null : joined;
      }
    }
    return this._shj;
  }
  /** d1 with every whitespace and control character removed. */
  get nows() {
    if (this._nows === undefined) this._nows = this.d1.replace(ALL_WS, '');
    return this._nows;
  }
  /** d1 with nested ${...} lookups resolved. */
  get jn() {
    if (this._jn === undefined) this._jn = this.d1.indexOf('${') === -1 ? this.d1 : unwrapLookups(this.d1);
    return this._jn;
  }
}

/**
 * @param {string} s value to normalise
 * @param {boolean} [plus] treat "+" as a space (query strings and urlencoded forms)
 * @returns {Normalized}
 */
function normalize(s, plus) {
  if (plus === true && s.indexOf('+') !== -1) s = s.replace(/\+/g, ' ');
  const st = { flags: 0 };
  let d = s;
  if (NEEDS_DECODE.test(s)) d = deepDecode(s, st);
  const d1 = d.toLowerCase();
  let norm = d1;
  if (NEEDS_COLLAPSE.test(d1)) {
    if (d1.indexOf('\n') !== -1 || d1.indexOf('\r') !== -1) st.flags |= F_CRLF;
    norm = d1.replace(COLLAPSE, ' ').trim();
  }
  return new Normalized(s, d1, norm, st.flags);
}

/** Decode a URL path once per layer; used for request-path checks. */
function decodePath(p) {
  const st = { flags: 0 };
  let cur = p;
  let i = 0;
  for (; i < 3; i++) {
    const next = pctDecode(cur, st);
    if (next === cur) break;
    if (i > 0) st.flags |= F_MULTI;
    cur = next;
  }
  if (i === 3) st.flags |= F_UNDECODED;
  if (cur.indexOf('\0') !== -1) st.flags |= F_NUL;
  return { path: cur, flags: st.flags };
}

module.exports = {
  normalize, decodePath, pctDecode, stripSqlComments, stripNestedSqlComments, stripSqlLineComments, joinSqlComments, unwrapLookups, Normalized,
  F_NUL, F_OVERLONG, F_CRLF, F_MULTI, F_NONASCII, F_BIDI, F_TAGCHARS, F_UNDECODED
};
