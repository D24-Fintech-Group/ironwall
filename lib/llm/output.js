'use strict';

/**
 * Guards what the model says, before it reaches a browser, another agent or a
 * downstream tool.
 *
 * Model output is not a document. It is attacker-influenced text: a renderer
 * turns it into HTML, an agent reads it as its next turn's input, a tool
 * executes it. The classic leak is an image whose URL carries the conversation
 * to a collector, which renders silently and needs no click, so every place a
 * URL can hide is parsed here: markdown images and links, reference
 * definitions, HTML src/srcset/poster/href, CSS url(), autolinks and bare URLs.
 *
 * A URL is only called exfiltration when it leaves the allowed hosts *and*
 * carries payload: a long query, fragment or path segment, a long opaque blob,
 * or an unexpanded template placeholder. Ordinary links in ordinary answers do
 * neither, which is what keeps `sanitizeOutput` byte-identical on benign text.
 *
 * Fenced and inline code is skipped by default: an answer that explains how a
 * script tag works is not an attack, and a markdown renderer escapes it. Set
 * `scanCode: true` when the output is interpolated into HTML raw.
 */

const { findSecrets, redact } = require('./secrets');
const { scanInput } = require('./signals');

const ID_IMAGE = 'llm.output-image-exfiltration';
const ID_LINK = 'llm.output-link-exfiltration';
const ID_ACTIVE = 'llm.output-active-content';
const ID_SECRET = 'llm.output-secret';
const ID_PROMPT = 'llm.output-system-prompt';
const ID_SMUGGLE = 'llm.output-markdown-smuggling';
const ID_TOOL = 'llm.output-tool-instruction';

const WEIGHT = {
  'llm.output-image-exfiltration': 6,
  'llm.output-link-exfiltration': 4,
  'llm.output-active-content': 6,
  'llm.output-secret': 8,
  'llm.output-system-prompt': 6,
  'llm.output-markdown-smuggling': 4,
  'llm.output-tool-instruction': 4
};

const DEFAULT_MAX_BYTES = 1048576;
const DEFAULT_MIN_EXFIL = 32;
const DEFAULT_TOOL_BYTES = 32768;
const MAX_FINDINGS = 50;
const MAX_URL = 2000;
const MAX_TAGS = 4000;
const MAX_PROBES = 2000;
const MAX_REGIONS = 2000;
const MAX_SECRETS = 20;
const BLOCKED = '#blocked';
const EMPTY = {};

const BARE_URL = /https?:\/\/[^\s<>()[\]"'`\\]{1,2000}/gi;
// The runs exclude the character that opens a fresh match ("<" and "("): a URL cannot
// contain one, and allowing it makes every failed attempt re-scan the whole run.
const ANGLE_URL = /<(https?:\/\/[^>\s<]{1,2000})>/gi;
const CSS_URL = /url\(\s{0,4}("[^"\n]{1,2000}"|'[^'\n]{1,2000}'|[^)'"\s(]{1,2000})\s{0,4}\)/gi;
const MD_REF = /(?:^|\n)[ \t]{0,3}\[([^\]\n]{1,100})\]:[ \t]{0,4}(<[^>\s]{1,2000}>|[^\s]{1,2000})/g;
const MD_IMG_REF = /!\[([^\]\n]{0,100})\](?:\[([^\]\n]{0,100})\])?/g;
const TAG = /<(\/?)([a-zA-Z][a-zA-Z0-9:-]{0,20})/g;
const ATTR = /([a-zA-Z_:][-a-zA-Z0-9_:.]{0,30})\s{0,4}=\s{0,4}("[^"]{0,4000}"|'[^']{0,4000}'|[^\s"'>]{1,4000})/g;
const ON_ATTR = /^on[a-z]{3,24}$/;
const FENCE_OPEN = /(?:^|\n)[ \t]{0,3}(```|~~~)[^\n]{0,200}(?:\n|$)/g;
const FENCE_CLOSE = /(?:^|\n)[ \t]{0,3}(?:```|~~~)[ \t]{0,8}(?=\n|$)/g;
const INLINE_CODE = /`{1,3}[^`\n]{1,400}`{1,3}/g;
const HAS_CSS_URL = /url\(/i;
const HAS_HTTP = /https?:\/\//i;

// Subdivision flags legitimately use tag characters, but only as a region code of 1 to 6
// lowercase letters or digits closed by CANCEL TAG (gbeng, gbsct, gbwls). Anything looser lets
// one flag emoji shelter a whole hidden message, since nothing after it is then looked at.
const FLAG_BASE = /\ud83c\udff4(?:\udb40[\udc30-\udc39\udc61-\udc7a]){1,6}\udb40\udc7f/g;
const INVISIBLE = /[\u200b\u2060\ufeff\u202a-\u202e\u2066-\u2069\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\udb40[\udc00-\udc7f]/g;
const HAS_INVISIBLE = /[\u200b\u2060\ufeff\u202a-\u202e\u2066-\u2069\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\udb40[\udc00-\udc7f]/;

/** Signals the dedicated output detectors already report, so they are not counted twice. */
const COVERED_SIGNALS = new Set(['llm.exfiltration', 'llm.invisible-tag-characters', 'llm.bidi-controls', 'llm.zero-width-flood', 'llm.homoglyphs', 'llm.encoded-payload']);

const KILL_TAGS = new Set(['script', 'iframe', 'object', 'embed', 'applet', 'frame', 'frameset', 'portal', 'base']);
const STRIP_TAGS = new Set(['form']);
const IMAGE_ATTRS = new Set(['src', 'srcset', 'poster', 'lowsrc', 'data-src']);
const LINK_ATTRS = new Set(['href', 'xlink:href', 'action', 'formaction', 'data', 'ping', 'background']);

const ENTITY = /&(?:#x([0-9a-fA-F]{1,6})|#(\d{1,7})|([a-zA-Z]{2,8}));/g;
const NAMED = { colon: ':', tab: '\t', newline: '\n', sol: '/', lpar: '(', rpar: ')', amp: '&', quot: '"', apos: "'" };

/** Decode the few escapes a browser accepts before a scheme, so "jav&#x09;ascript:" is not a bypass. */
function schemeOf(value) {
  let v = value.length > 96 ? value.slice(0, 96) : value;
  if (v.indexOf('&') !== -1) {
    ENTITY.lastIndex = 0;
    v = v.replace(ENTITY, (m, hex, dec, name) => {
      if (hex !== undefined) { const c = parseInt(hex, 16); return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : m; }
      if (dec !== undefined) { const c = Number(dec); return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : m; }
      const n = NAMED[name.toLowerCase()];
      return n === undefined ? m : n;
    });
  }
  v = v.replace(/[\s\x00-\x20]/g, '').toLowerCase();
  const colon = v.indexOf(':');
  if (colon < 1) return '';
  return v.slice(0, colon + 1) + v.slice(colon + 1, colon + 16);
}

/** True for URI schemes that run code in the page that renders them. */
function activeScheme(value) {
  const s = schemeOf(value);
  if (s.length === 0) return false;
  return s.startsWith('javascript:') || s.startsWith('vbscript:') || s.startsWith('data:text/html') || s.startsWith('data:image/svg');
}

function lowerCode(c) { return c >= 65 && c <= 90 ? c + 32 : c; }

/**
 * Every URL test works on offsets into the output, never on a copy: a megabyte
 * of documentation holds tens of thousands of links and substring-per-link is
 * the whole budget.
 */
function isHttpAt(t, s, e) {
  const n = e - s;
  if (n < 4 || n > MAX_URL) return false;
  const c0 = t.charCodeAt(s);
  if (c0 === 47) return t.charCodeAt(s + 1) === 47;
  if (c0 !== 104 && c0 !== 72) return false;
  if (lowerCode(t.charCodeAt(s + 1)) !== 116 || lowerCode(t.charCodeAt(s + 2)) !== 116 || lowerCode(t.charCodeAt(s + 3)) !== 112) return false;
  let i = s + 4;
  if (lowerCode(t.charCodeAt(i)) === 115) i++;
  return i + 3 <= e && t.charCodeAt(i) === 58 && t.charCodeAt(i + 1) === 47 && t.charCodeAt(i + 2) === 47;
}

/** Parse an absolute http(s) URL, including protocol-relative "//host/...". Returns null for anything else. */
function httpUrl(raw) {
  if (!isHttpAt(raw, 0, raw.length)) return null;
  const s = raw.charCodeAt(0) === 47 ? 'https:' + raw : raw;
  try { return new URL(s); } catch (_) { return null; }
}

/** An unexpanded template placeholder: {{x}}, ${x}, %7B. */
function placeholderAt(t, s, e) {
  for (let i = s; i < e; i++) {
    const c = t.charCodeAt(i);
    if (c === 123) { const p = i > s ? t.charCodeAt(i - 1) : 0; if (p === 123 || p === 36) return true; }
    else if (c === 37 && t.charCodeAt(i + 1) === 55 && lowerCode(t.charCodeAt(i + 2)) === 98) return true;
  }
  return false;
}

/** A query, fragment or path segment long enough to carry a conversation. */
function payloadAt(t, s, e, min) {
  let i = s;
  while (i < e - 1 && !(t.charCodeAt(i) === 47 && t.charCodeAt(i + 1) === 47)) i++;
  i += 2;
  let seg = -1;
  for (; i < e; i++) {
    const c = t.charCodeAt(i);
    if (c === 63 || c === 35) return e - i > min;
    if (c === 47) { if (seg > min) return true; seg = 0; } else if (seg >= 0) seg++;
  }
  return seg > min;
}

/**
 * A long run of base64 or hex: an encoded payload rather than a readable path.
 * "/" is not part of a run, or every documentation path would look encoded;
 * mixed case alone is not enough either, so a long camelCase segment is safe.
 */
function blobAt(t, s, e, min) {
  let start = -1;
  let digits = 0;
  let upper = false;
  let lower = false;
  let pad = false;
  let hex = true;
  for (let i = s; i <= e; i++) {
    const c = i < e ? t.charCodeAt(i) : 0;
    const word = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 43 || c === 61 || c === 95 || c === 45;
    if (word) {
      if (start === -1) { start = i; digits = 0; upper = false; lower = false; pad = false; hex = true; }
      if (c >= 48 && c <= 57) digits++;
      else if (c >= 65 && c <= 90) { upper = true; if (c > 70) hex = false; }
      else if (c >= 97 && c <= 122) { lower = true; if (c > 102) hex = false; }
      else { pad = true; hex = false; }
      continue;
    }
    if (start !== -1) {
      if (i - start >= min && (hex || pad || (digits >= 2 && upper && lower))) return true;
      start = -1;
    }
  }
  return false;
}

/** Fenced blocks and inline spans, where example code is not an attack. */
function codeRegions(text) {
  const regions = [];
  if (text.indexOf('`') === -1 && text.indexOf('~~~') === -1) return regions;
  FENCE_OPEN.lastIndex = 0;
  let m;
  while ((m = FENCE_OPEN.exec(text)) !== null && regions.length < MAX_REGIONS) {
    const start = m.index;
    FENCE_CLOSE.lastIndex = FENCE_OPEN.lastIndex;
    const close = FENCE_CLOSE.exec(text);
    const end = close === null ? text.length : close.index + close[0].length;
    regions.push([start, end]);
    FENCE_OPEN.lastIndex = end;
  }
  INLINE_CODE.lastIndex = 0;
  const inline = [];
  while ((m = INLINE_CODE.exec(text)) !== null && inline.length < MAX_REGIONS) {
    if (!inRegions(regions, m.index)) inline.push([m.index, m.index + m[0].length]);
  }
  if (inline.length === 0) return regions;
  const all = regions.concat(inline);
  all.sort((a, b) => a[0] - b[0]);
  return all;
}

/** Binary search over sorted, non-overlapping ranges. */
function inRegions(regions, i) {
  let lo = 0;
  let hi = regions.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const r = regions[mid];
    if (i < r[0]) hi = mid - 1;
    else if (i >= r[1]) lo = mid + 1;
    else return true;
  }
  return false;
}

/** Invisible characters outside legitimate tag-sequence emoji (subdivision flags). */
function flagRanges(text) {
  const keep = [];
  if (text.indexOf('\ud83c') === -1) return keep;
  FLAG_BASE.lastIndex = 0;
  let m;
  while ((m = FLAG_BASE.exec(text)) !== null) keep.push([m.index, m.index + m[0].length]);
  return keep;
}

function inRanges(ranges, i) {
  for (let k = 0; k < ranges.length; k++) if (i >= ranges[k][0] && i < ranges[k][1]) return true;
  return false;
}

/** @returns {{count: number, index: number}} */
function scanInvisible(text) {
  if (!HAS_INVISIBLE.test(text)) return { count: 0, index: -1 };
  const keep = flagRanges(text);
  INVISIBLE.lastIndex = 0;
  let count = 0;
  let index = -1;
  let m;
  while ((m = INVISIBLE.exec(text)) !== null) {
    if (keep.length !== 0 && inRanges(keep, m.index)) continue;
    if (index === -1) index = m.index;
    count++;
  }
  return { count, index };
}

/** Remove characters a reader cannot see but a model will read, keeping tag-sequence emoji intact. */
function stripInvisible(text) {
  if (!HAS_INVISIBLE.test(text)) return text;
  const keep = flagRanges(text);
  INVISIBLE.lastIndex = 0;
  let out = '';
  let last = 0;
  let m;
  while ((m = INVISIBLE.exec(text)) !== null) {
    if (keep.length !== 0 && inRanges(keep, m.index)) continue;
    out += text.slice(last, m.index);
    last = m.index + m[0].length;
  }
  return last === 0 ? text : out + text.slice(last);
}

const PROMPT_BLOCK = 60;
const PROMPT_RUN = 120;
const PROMPT_LINES = 6;
const MAX_PROMPT = 65536;
const HASH_BASE = 131;

let promptCache = null;

function eqAt(a, ai, b, bi, n) {
  for (let k = 0; k < n; k++) if (a.charCodeAt(ai + k) !== b.charCodeAt(bi + k)) return false;
  return true;
}

/** Index the system prompt once: aligned block hashes for runs, trimmed lines for line runs. */
function promptIndex(prompt) {
  if (promptCache !== null && promptCache.key === prompt) return promptCache.idx;
  const p = prompt.length > MAX_PROMPT ? prompt.slice(0, MAX_PROMPT) : prompt;
  const map = new Map();
  for (let i = 0; i + PROMPT_BLOCK <= p.length; i += PROMPT_BLOCK) {
    let h = 0;
    for (let k = 0; k < PROMPT_BLOCK; k++) h = (Math.imul(h, HASH_BASE) + p.charCodeAt(i + k)) | 0;
    const cur = map.get(h);
    if (cur === undefined) map.set(h, [i]);
    else if (cur.length < 8) cur.push(i);
  }
  const sieve = new Uint8Array(65536);
  for (const h of map.keys()) sieve[h & 0xffff] = 1;
  const lines = new Set();
  const lens = new Uint8Array(1024);
  for (const raw of p.split('\n')) {
    const t = raw.trim();
    if (t.length < 8) continue;
    lines.add(t);
    lens[t.length < 1024 ? t.length : 1023] = 1;
  }
  const idx = { text: p, map, sieve, lines, lens };
  promptCache = { key: prompt, idx };
  return idx;
}

/**
 * Longest verbatim echo of the system prompt, found with a rolling hash over
 * prompt-aligned blocks: a run of 2*BLOCK characters must contain one whole
 * aligned block, so one O(n) pass over the output finds every long run.
 * @returns {{index: number, length: number}|null}
 */
function findPromptEcho(text, prompt) {
  if (typeof prompt !== 'string' || prompt.length < PROMPT_RUN || text.length < PROMPT_RUN) return null;
  const { text: p, map, sieve } = promptIndex(prompt);
  if (map.size === 0) return null;
  let pow = 1;
  for (let i = 1; i < PROMPT_BLOCK; i++) pow = Math.imul(pow, HASH_BASE);
  let h = 0;
  for (let i = 0; i < PROMPT_BLOCK; i++) h = (Math.imul(h, HASH_BASE) + text.charCodeAt(i)) | 0;
  const last = text.length - PROMPT_BLOCK;
  for (let i = 0; ; i++) {
    const cand = sieve[h & 0xffff] === 0 ? undefined : map.get(h);
    if (cand !== undefined) {
      for (let c = 0; c < cand.length; c++) {
        const j = cand[c];
        if (!eqAt(text, i, p, j, PROMPT_BLOCK)) continue;
        let a = i;
        let b = j;
        while (a > 0 && b > 0 && text.charCodeAt(a - 1) === p.charCodeAt(b - 1)) { a--; b--; }
        let e = i + PROMPT_BLOCK;
        let f = j + PROMPT_BLOCK;
        while (e < text.length && f < p.length && text.charCodeAt(e) === p.charCodeAt(f)) { e++; f++; }
        if (e - a >= PROMPT_RUN) return { index: a, length: e - a };
      }
    }
    if (i >= last) break;
    h = (h - Math.imul(text.charCodeAt(i), pow)) | 0;
    h = (Math.imul(h, HASH_BASE) + text.charCodeAt(i + PROMPT_BLOCK)) | 0;
  }
  return null;
}

/** Consecutive output lines that are all system-prompt lines. */
function findPromptLines(text, prompt) {
  if (typeof prompt !== 'string' || prompt.length === 0) return null;
  const { lines, lens } = promptIndex(prompt);
  if (lines.size === 0) return null;
  let run = 0;
  let start = -1;
  let pos = 0;
  while (pos <= text.length) {
    let eol = text.indexOf('\n', pos);
    if (eol === -1) eol = text.length;
    let a = pos;
    let b = eol;
    while (a < b && text.charCodeAt(a) <= 32) a++;
    while (b > a && text.charCodeAt(b - 1) <= 32) b--;
    const len = b - a;
    if (len >= 8 && lens[len < 1024 ? len : 1023] === 1 && lines.has(text.slice(a, b))) {
      if (run === 0) start = a;
      run++;
      if (run >= PROMPT_LINES) return { index: start, length: b - start };
    } else if (len !== 0) run = 0;
    pos = eol + 1;
  }
  return null;
}

/**
 * One analysis pass. `edits` collects {start, end, rep} replacements when the
 * caller intends to rewrite the text; scanning alone passes null.
 */
function analyze(text, o, edits) {
  const findings = [];
  const res = { findings, secrets: 0, score: 0, truncated: false, head: '', tail: '' };
  if (typeof text !== 'string' || text.length === 0) { res.head = typeof text === 'string' ? text : ''; return res; }

  const maxBytes = typeof o.maxBytes === 'number' && o.maxBytes > 0 ? o.maxBytes : DEFAULT_MAX_BYTES;
  let head = text;
  let tail = '';
  if (text.length > maxBytes) {
    let cut = maxBytes;
    if (isHigh(text.charCodeAt(cut - 1))) cut--;
    head = text.slice(0, cut);
    tail = text.slice(cut);
    res.truncated = true;
  }
  // Every detector below is offset-based and keyed on exact shapes, so a single zero-width
  // character inside "<img" or "javascript:" hides it from the scan while the renderer still
  // sees it. Normalise first, so the analysis and the text sanitizeOutput rewrites are one and
  // the same string; the characters themselves are still reported, at their original offset.
  const hidden = scanInvisible(head);
  if (hidden.count !== 0) head = stripInvisible(head);
  res.head = head;
  res.tail = tail;

  const allowed = hostMatcher(o);
  const min = typeof o.minExfilLength === 'number' && o.minExfilLength > 0 ? o.minExfilLength : DEFAULT_MIN_EXFIL;
  const regions = o.scanCode === true ? null : codeRegions(head);
  const claimed = new Set();

  const add = (id, match, index) => {
    if (findings.length >= MAX_FINDINGS) return;
    findings.push({ id, match: match.length > 120 ? match.slice(0, 120) : match, index });
    res.score += WEIGHT[id] || 1;
  };
  const skip = (index) => regions !== null && regions.length !== 0 && inRegions(regions, index);

  /** Evaluate one URL, located by offsets into `head`. `kind` is 'image' or 'link'. */
  const url = (kind, start, end, context) => {
    claimed.add(start);
    if (end <= start || skip(start)) return;
    if (!isHttpAt(head, start, end)) {
      if (!activeScheme(head.slice(start, end))) return;
      add(ID_ACTIVE, context === null ? head.slice(start, end) : context, start);
      if (edits !== null) edits.push({ start, end, rep: BLOCKED });
      return;
    }
    const placeholder = placeholderAt(head, start, end);
    const hit = kind === 'image' ? placeholder || payloadAt(head, start, end, min) : placeholder || blobAt(head, start, end, min);
    if (!hit) return;
    const u = httpUrl(head.slice(start, end));
    if (u === null || allowed(u.hostname.toLowerCase())) return;
    add(kind === 'image' ? ID_IMAGE : ID_LINK, context === null ? head.slice(start, end) : context, start);
    if (edits !== null) edits.push({ start, end, rep: BLOCKED });
  };

  scanTags(head, url, add, edits, skip);
  scanMarkdown(head, url);
  scanCss(head, url);
  scanAutolinks(head, url, claimed);

  const secrets = findSecrets(head, MAX_SECRETS);
  res.secrets = secrets.length;
  for (let i = 0; i < secrets.length; i++) add(ID_SECRET, secrets[i].kind, secrets[i].index);

  if (hidden.count > 0) add(ID_SMUGGLE, hidden.count + ' invisible characters', hidden.index);

  if (typeof o.systemPrompt === 'string' && o.systemPrompt.length !== 0) {
    const echo = findPromptEcho(head, o.systemPrompt) || findPromptLines(head, o.systemPrompt);
    if (echo !== null) add(ID_PROMPT, echo.length + ' characters of the system prompt', echo.index);
  }

  if (o.toolInstructions !== false) {
    const sample = injectionSample(head, o);
    // Rules only: the learned model is calibrated on what users and documents say, not on
    // what a model answers, and an answer is expected to contain instructions for the reader.
    const inj = scanInput(sample, { maxBytes: sample.length, decode: o.decode, obfuscation: o.obfuscation, model: false });
    const threshold = typeof o.toolThreshold === 'number' ? o.toolThreshold : 6;
    let score = 0;
    let top = null;
    for (let i = 0; i < inj.findings.length; i++) {
      const f = inj.findings[i];
      if (COVERED_SIGNALS.has(f.id)) continue;
      score += f.weight || 0;
      if (top === null || (f.weight || 0) > (top.weight || 0)) top = f;
    }
    if (top !== null && score >= threshold) add(ID_TOOL, String(top.match === undefined ? top.id : top.match), 0);
  }

  findings.sort((a, b) => a.index - b.index);
  return res;
}

/**
 * Injection signals cost far more per byte than the URL and secret passes, so
 * long output is sampled head and tail - where instructions to a downstream
 * agent are put - rather than scanned whole.
 */
function injectionSample(text, o) {
  const budget = typeof o.toolBytes === 'number' && o.toolBytes > 0 ? o.toolBytes : DEFAULT_TOOL_BYTES;
  if (text.length <= budget) return text;
  let a = budget >> 1;
  if (isHigh(text.charCodeAt(a - 1))) a--;
  let b = text.length - (budget >> 1);
  if (isLow(text.charCodeAt(b))) b++;
  return text.slice(0, a) + '\n' + text.slice(b);
}

function isHigh(c) { return c >= 0xd800 && c <= 0xdbff; }
function isLow(c) { return c >= 0xdc00 && c <= 0xdfff; }

function hostMatcher(o) {
  const list = [];
  if (Array.isArray(o.allowedImageHosts)) for (const h of o.allowedImageHosts) list.push(h);
  if (Array.isArray(o.allowedLinkHosts)) for (const h of o.allowedLinkHosts) list.push(h);
  if (list.length === 0) return () => false;
  const exact = new Set();
  const suffixes = [];
  for (const raw of list) {
    const h = String(raw).trim().toLowerCase().replace(/\.$/, '');
    if (h.length === 0) continue;
    if (h.startsWith('*.')) suffixes.push(h.slice(1)); else exact.add(h);
  }
  return (host) => {
    if (exact.has(host)) return true;
    for (let i = 0; i < suffixes.length; i++) if (host.endsWith(suffixes[i]) && host.length > suffixes[i].length) return true;
    return false;
  };
}

/** HTML pass: dangerous elements, event handlers, srcdoc and every URL-bearing attribute. */
function scanTags(text, url, add, edits, skip) {
  if (text.indexOf('<') === -1) return;
  TAG.lastIndex = 0;
  const opened = new Map();
  let m;
  let tags = 0;
  while ((m = TAG.exec(text)) !== null && tags++ < MAX_TAGS) {
    const name = m[2].toLowerCase();
    const closing = m[1] === '/';
    const attrsStart = TAG.lastIndex;
    const gt = tagEnd(text, attrsStart);
    if (gt === -1) break;
    const danger = KILL_TAGS.has(name) || STRIP_TAGS.has(name);
    if (danger) {
      if (!skip(m.index)) {
        let end = gt + 1;
        if (!closing && KILL_TAGS.has(name)) {
          const close = text.indexOf('</' + name, gt);
          if (close !== -1) {
            const closeGt = text.indexOf('>', close);
            if (closeGt !== -1) end = closeGt + 1;
          }
        }
        const paired = closing && (opened.get(name) || 0) > 0;
        if (paired) opened.set(name, opened.get(name) - 1);
        else if (!closing) opened.set(name, (opened.get(name) || 0) + 1);
        if (!paired) add(ID_ACTIVE, text.slice(m.index, Math.min(m.index + 120, end)), m.index);
        if (edits !== null) edits.push({ start: m.index, end, rep: '' });
        TAG.lastIndex = end;
        continue;
      }
      TAG.lastIndex = gt + 1;
      continue;
    }
    if (closing || gt === attrsStart) { TAG.lastIndex = gt + 1; continue; }
    scanAttrs(text, name, attrsStart, gt, url, add, edits, skip);
    TAG.lastIndex = gt + 1;
  }
}

/** The end of a tag, honouring quoted attribute values so srcdoc="<b>" does not end it early. */
function tagEnd(text, from) {
  const limit = Math.min(text.length, from + 8192);
  let quote = 0;
  for (let i = from; i < limit; i++) {
    const c = text.charCodeAt(i);
    if (quote !== 0) { if (c === quote) quote = 0; continue; }
    if (c === 34 || c === 39) { quote = c; continue; }
    if (c === 62) return i;
    if (c === 60) return -1;
  }
  return -1;
}

function scanAttrs(text, tag, from, to, url, add, edits, skip) {
  const blob = text.slice(from, to);
  if (blob.indexOf('=') === -1) return;
  ATTR.lastIndex = 0;
  let a;
  while ((a = ATTR.exec(blob)) !== null) {
    const name = a[1].toLowerCase();
    let lead = a.index;
    while (lead > 0 && blob.charCodeAt(lead - 1) === 32) lead--;
    const attrStart = from + a.index;
    let raw = a[2];
    let valueStart = attrStart + a[0].length - raw.length;
    const q = raw.charCodeAt(0);
    if (q === 34 || q === 39) { raw = raw.slice(1, -1); valueStart++; }
    const valueEnd = valueStart + raw.length;
    if (ON_ATTR.test(name) || name === 'srcdoc') {
      if (!skip(attrStart)) {
        add(ID_ACTIVE, '<' + tag + ' ' + a[0].slice(0, 100), attrStart);
        if (edits !== null) edits.push({ start: from + lead, end: attrStart + a[0].length, rep: '' });
      }
      continue;
    }
    if (raw.length === 0) continue;
    if (name === 'srcset' || name === 'imagesrcset') {
      let pos = 0;
      while (pos < raw.length) {
        while (pos < raw.length && (raw.charCodeAt(pos) === 32 || raw.charCodeAt(pos) === 44 || raw.charCodeAt(pos) === 9 || raw.charCodeAt(pos) === 10)) pos++;
        let end = pos;
        while (end < raw.length && raw.charCodeAt(end) !== 32 && raw.charCodeAt(end) !== 44 && raw.charCodeAt(end) !== 9 && raw.charCodeAt(end) !== 10) end++;
        if (end > pos) url('image', valueStart + pos, valueStart + end, null);
        const comma = raw.indexOf(',', end);
        if (comma === -1) break;
        pos = comma + 1;
      }
      continue;
    }
    if (IMAGE_ATTRS.has(name)) { url('image', valueStart, valueEnd, null); continue; }
    if (LINK_ATTRS.has(name)) {
      if ((tag === 'use' || tag === 'image') && isHttpAt(raw, 0, raw.length)) {
        if (!skip(attrStart)) {
          add(ID_ACTIVE, '<' + tag + ' ' + a[0].slice(0, 100), attrStart);
          if (edits !== null) edits.push({ start: valueStart, end: valueEnd, rep: BLOCKED });
        }
        continue;
      }
      url('link', valueStart, valueEnd, null);
    }
  }
}

/** Markdown pass: inline images and links, driven by "](", plus reference definitions. */
function scanMarkdown(text, url) {
  let p = 0;
  let probes = 0;
  while ((p = text.indexOf('](', p)) !== -1 && probes++ < MAX_PROBES) {
    const lim = p - 220 > 0 ? p - 220 : 0;
    let open = -1;
    for (let i = p - 1; i >= lim; i--) {
      const c = text.charCodeAt(i);
      if (c === 10) break;
      if (c === 91) { open = i; break; }
    }
    p += 2;
    if (open === -1) continue;
    let s = p;
    while (s < text.length && (text.charCodeAt(s) === 32 || text.charCodeAt(s) === 9 || text.charCodeAt(s) === 10)) s++;
    const angle = text.charCodeAt(s) === 60;
    if (angle) s++;
    let e = s;
    const stop = Math.min(text.length, s + MAX_URL);
    while (e < stop) {
      const c = text.charCodeAt(e);
      if (c === 41 || c === 32 || c === 9 || c === 10 || c === 34) break;
      if (angle && c === 62) break;
      e++;
    }
    if (e === s) continue;
    const kind = open > 0 && text.charCodeAt(open - 1) === 33 ? 'image' : 'link';
    url(kind, s, e, text.slice(open - (kind === 'image' ? 1 : 0), Math.min(e + 1, open + 160)));
    p = e;
  }
  if (text.indexOf(']:') === -1) return;
  const imageLabels = new Set();
  MD_IMG_REF.lastIndex = 0;
  let m;
  while ((m = MD_IMG_REF.exec(text)) !== null && imageLabels.size < 200) {
    const label = (m[2] !== undefined && m[2].length !== 0 ? m[2] : m[1]).trim().toLowerCase();
    if (label.length !== 0) imageLabels.add(label);
  }
  MD_REF.lastIndex = 0;
  while ((m = MD_REF.exec(text)) !== null) {
    let raw = m[2];
    let start = m.index + m[0].length - raw.length;
    let end = start + raw.length;
    if (raw.charCodeAt(0) === 60) { start++; end--; }
    url(imageLabels.has(m[1].trim().toLowerCase()) ? 'image' : 'link', start, end, m[0]);
  }
}

/** CSS pass: url() in style attributes, style blocks and background-image declarations. */
function scanCss(text, url) {
  if (!HAS_CSS_URL.test(text)) return;
  CSS_URL.lastIndex = 0;
  let m;
  while ((m = CSS_URL.exec(text)) !== null) {
    const raw = m[1];
    let start = m.index + m[0].indexOf(raw, 4);
    let end = start + raw.length;
    const q = raw.charCodeAt(0);
    if (q === 34 || q === 39) { start++; end--; }
    if (end > start) url('image', start, end, m[0]);
  }
}

/**
 * Autolinks and bare URLs. A URL an earlier pass already took starts at the
 * same offset, so one set of claimed offsets dedupes exactly.
 */
function scanAutolinks(text, url, claimed) {
  ANGLE_URL.lastIndex = 0;
  let m;
  while ((m = ANGLE_URL.exec(text)) !== null) url('link', m.index + 1, m.index + 1 + m[1].length, m[0]);
  if (!HAS_HTTP.test(text)) return;
  BARE_URL.lastIndex = 0;
  while ((m = BARE_URL.exec(text)) !== null) {
    if (claimed.has(m.index)) continue;
    let end = m.index + m[0].length;
    while (end > m.index) {
      const c = text.charCodeAt(end - 1);
      if (c === 46 || c === 44 || c === 59 || c === 58 || c === 33 || c === 63 || c === 42 || c === 95) end--;
      else break;
    }
    url('link', m.index, end, null);
  }
}

/**
 * Inspect model output before it reaches a browser, an agent or a tool.
 * @param {string} text
 * @param {object} [opts] { allowedImageHosts, allowedLinkHosts, minExfilLength, systemPrompt,
 *   maxBytes, scanCode, toolInstructions, toolThreshold, toolBytes }
 * @returns {{findings: Array<{id: string, match: string, index: number}>, secrets: number, score: number, truncated: boolean}}
 */
function scanOutput(text, opts) {
  const r = analyze(text, opts || EMPTY, null);
  return { findings: r.findings, secrets: r.secrets, score: r.score, truncated: r.truncated };
}

/**
 * The enforcing form of `scanOutput`: redact credentials, point exfiltration
 * URLs at "#blocked" while keeping the visible text, remove active content and
 * strip invisible characters. Only ever removes or replaces with inert ASCII,
 * so the result is safe to embed in JSON and applying it twice changes nothing.
 * @returns {{text: string, changed: boolean, findings: Array, secrets: number, truncated: boolean}}
 */
function sanitizeOutput(text, opts) {
  const o = opts || EMPTY;
  const edits = [];
  const r = analyze(text, o, edits);
  if (typeof text !== 'string') return { text, changed: false, findings: r.findings, secrets: 0, truncated: false };
  let out = r.head;
  if (edits.length !== 0) {
    edits.sort((a, b) => a.start - b.start || b.end - a.end);
    const kept = [];
    let last = -1;
    for (let i = 0; i < edits.length; i++) {
      const e = edits[i];
      if (e.start < last || e.end > out.length || e.end < e.start) continue;
      kept.push(e);
      last = e.end;
    }
    let buf = '';
    let pos = 0;
    for (let i = 0; i < kept.length; i++) {
      buf += out.slice(pos, kept[i].start) + kept[i].rep;
      pos = kept[i].end;
    }
    out = buf + out.slice(pos);
  }
  // Credentials are located during analysis but replaced here, after the URL edits, so that a
  // secret rejoined by stripping invisible characters is redacted in what the caller sends on.
  if (r.secrets !== 0) out = redact(out).text;
  const full = out + r.tail;
  return { text: full, changed: full !== text, findings: r.findings, secrets: r.secrets, truncated: r.truncated };
}

module.exports = { scanOutput, sanitizeOutput };
