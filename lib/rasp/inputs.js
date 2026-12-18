'use strict';

/**
 * The values a request brought in, as application code will see them.
 *
 * The runtime guards answer one question: did text from the request end up
 * inside a database query, a shell command, a file path or an outbound URL in
 * a way that changes what that operation means? For that they need the request's
 * values, and need to find them inside the operation's text quickly.
 */

const WORD_ONLY = /^\w*$/;
const MAX_VARIANT_PARTS = 64;
const MAX_JSON_STRINGS = 500;
const LINEAR_MAX = 24;

function addOne(idx, s) {
  if (typeof s !== 'string') return;
  let v = s.trim();
  if (v.length < 2 || WORD_ONLY.test(v)) return; // letters, digits and "_" cannot leave any syntactic context
  v = v.toLowerCase();
  if (idx.seen.has(v)) return;
  idx.seen.add(v);
  idx.list.push(v);
}

function addWithVariants(idx, s) {
  addOne(idx, s);
  const n = s.length;
  if (n < 2) return;
  // What cookie parsers and double-decoding handlers produce.
  if (s.indexOf('%') !== -1) {
    try { const d = decodeURIComponent(s); if (d !== s) addOne(idx, d); } catch (_) { /* not an encoded value */ }
  }
  // Code that splits a list parameter passes on the pieces.
  if (s.indexOf(',') !== -1 && n <= 16384) {
    const parts = s.split(',');
    if (parts.length <= MAX_VARIANT_PARTS) for (let i = 0; i < parts.length; i++) addOne(idx, parts[i]);
  }
  // A JSON document inside a string value ("filter={...}") is parsed by the application; its strings are inputs too.
  const c = s.charCodeAt(0);
  if ((c === 123 || c === 91) && n <= 65536) {
    let parsed;
    try { parsed = JSON.parse(s); } catch (_) { parsed = undefined; }
    if (parsed !== undefined && parsed !== null && typeof parsed === 'object') {
      const stack = [parsed];
      let count = 0;
      while (stack.length > 0 && count < MAX_JSON_STRINGS) {
        const val = stack.pop();
        if (typeof val === 'string') { count++; addOne(idx, val); } else if (Array.isArray(val)) {
          for (let i = 0; i < val.length && i < MAX_JSON_STRINGS; i++) stack.push(val[i]);
        } else if (val !== null && typeof val === 'object') {
          for (const k of Object.keys(val)) { addOne(idx, k); stack.push(val[k]); }
        }
      }
    }
  }
}

/**
 * Build (or bring up to date) the list of request values for a context.
 * @returns {{list: string[], seen: Set<string>, done: number, map: Map|null, mapped: number}}
 */
function inputsOf(ctx) {
  let idx = ctx.inputIndex;
  if (idx === null || idx === undefined) {
    idx = ctx.inputIndex = { list: [], seen: new Set(), done: 0, map: null, mapped: 0, short: null };
    // Path segments, the way a router hands them to a handler as parameters.
    const raw = ctx.path;
    if (typeof raw === 'string' && raw.length > 1) {
      const segs = raw.split('/');
      for (let i = 0; i < segs.length; i++) {
        const seg = segs[i];
        if (seg.length < 2) continue;
        let dec = seg;
        if (seg.indexOf('%') !== -1) { try { dec = decodeURIComponent(seg); } catch (_) { dec = seg; } }
        addWithVariants(idx, dec);
      }
      if (ctx.pathDecoded && ctx.pathDecoded !== raw) {
        const segs2 = ctx.pathDecoded.split('/');
        for (let i = 0; i < segs2.length; i++) addOne(idx, segs2[i]);
      }
    }
  }
  const inputs = ctx.inputs;
  if (inputs !== null && inputs !== undefined) {
    for (let i = idx.done; i < inputs.length; i++) addWithVariants(idx, inputs[i]);
    idx.done = inputs.length;
  }
  return idx;
}

function key3(s, i) {
  return (s.charCodeAt(i) & 0xff) | ((s.charCodeAt(i + 1) & 0xff) << 8) | ((s.charCodeAt(i + 2) & 0xff) << 16);
}

/**
 * Find request values inside `hay` (already lower-cased). Calls `cb(value, position)` for each
 * occurrence and stops when `cb` returns true.
 * With few values this is a handful of substring searches; with many, a table keyed by each
 * value's first three characters keeps the cost proportional to the length of `hay`.
 * @returns {boolean} true when `cb` stopped the search
 */
function findIn(idx, hay, minLen, cb) {
  const list = idx.list;
  const n = list.length;
  if (n === 0) return false;
  const hl = hay.length;
  if (n <= LINEAR_MAX) {
    for (let i = 0; i < n; i++) {
      const v = list[i];
      const vl = v.length;
      if (vl < minLen || vl > hl) continue;
      let pos = hay.indexOf(v);
      let hits = 0;
      while (pos !== -1) {
        if (cb(v, pos)) return true;
        // The caller carries the real budget. A low cap here made the guard less thorough for a
        // request with few parameters than for one with many, which is the wrong way round.
        if (++hits >= 64) break;
        pos = hay.indexOf(v, pos + 1);
      }
    }
    return false;
  }
  if (idx.map === null) { idx.map = new Map(); idx.mapped = 0; idx.short = []; }
  const map = idx.map;
  for (let i = idx.mapped; i < n; i++) {
    const v = list[i];
    if (v.length < 3) { idx.short.push(v); continue; }
    const k = key3(v, 0);
    const bucket = map.get(k);
    if (bucket === undefined) map.set(k, [v]); else bucket.push(v);
  }
  idx.mapped = n;
  if (minLen < 3) {
    for (let i = 0; i < idx.short.length; i++) {
      const v = idx.short[i];
      if (v.length < minLen) continue;
      // Every occurrence, as in the linear path above: a short value may sit harmlessly at its first
      // position in the text and bring syntax at a later one.
      let pos = hay.indexOf(v);
      let hits = 0;
      while (pos !== -1) {
        if (cb(v, pos)) return true;
        if (++hits >= 64) break;
        pos = hay.indexOf(v, pos + 1);
      }
    }
  }
  for (let pos = 0; pos + 3 <= hl; pos++) {
    const bucket = map.get(key3(hay, pos));
    if (bucket === undefined) continue;
    for (let b = 0; b < bucket.length; b++) {
      const v = bucket[b];
      if (v.length < minLen || pos + v.length > hl) continue;
      if (hay.startsWith(v, pos) && cb(v, pos)) return true;
    }
  }
  return false;
}

module.exports = { inputsOf, findIn, addWithVariants, WORD_ONLY };
