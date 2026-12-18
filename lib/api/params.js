'use strict';

/**
 * How much of a collection one request may ask for, and how much of it one caller may take.
 *
 * Every list endpoint has a page size parameter and nobody writes a cap for it. The three
 * things that follow are all the same attack seen from different sides: one request that
 * asks for a million rows, a walk through a deep offset nobody browses to, and a steady
 * stream of honest-looking pages that together copy the table.
 */

/** Parameters that say how many items to return. */
const SIZE_PARAMS = new Set([
  'limit', 'per_page', 'perpage', 'pagesize', 'page_size', 'size', 'count', 'take', 'first', 'last',
  'rows', 'max', 'maxresults', 'max_results', 'top', '$top', 'n', 'results', 'length', 'pagelen'
]);
/** Parameters that say where in a collection to start. */
const OFFSET_PARAMS = new Set(['offset', 'skip', '$skip', 'start', 'startindex', 'start_index', 'from', 'startat']);
/** Parameters that say which page to return; multiplied by the page size, a page number is an offset. */
const PAGE_PARAMS = new Set(['page', 'pagenum', 'page_number', 'pagenumber', 'p']);

/** A parameter value as a whole number, or null when it is not one. Bounded: no number is read past 18 digits. */
function asNumber(v) {
  if (typeof v === 'number') return Number.isFinite(v) ? Math.floor(v) : null;
  if (typeof v !== 'string' || v.length === 0 || v.length > 18) return null;
  let i = 0;
  let neg = false;
  if (v.charCodeAt(0) === 45) { neg = true; i = 1; }
  if (i === v.length) return null;
  let n = 0;
  for (; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 48 || c > 57) return null;
    n = n * 10 + (c - 48);
  }
  return neg ? -n : n;
}

/** The largest value one of a set of parameters was given. Repeated parameters count as their largest. */
function largest(obj, names) {
  let best = 0;
  let name = '';
  for (const k of Object.keys(obj)) {
    if (k.length > 24) continue;
    const key = k.toLowerCase();
    if (!names.has(key)) continue;
    const v = obj[k];
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length && i < 20; i++) {
        const n = asNumber(v[i]);
        if (n !== null && n > best) { best = n; name = key; }
      }
      continue;
    }
    const n = asNumber(v);
    if (n !== null && n > best) { best = n; name = key; }
  }
  return { value: best, name };
}

/**
 * What a request asks a collection for.
 * @param {object} params query or body object
 * @returns {{size: number, sizeName: string, offset: number, offsetName: string}}
 */
function pagination(params) {
  const size = largest(params, SIZE_PARAMS);
  const off = largest(params, OFFSET_PARAMS);
  const page = largest(params, PAGE_PARAMS);
  let offset = off.value;
  let offsetName = off.name;
  if (page.value > 1) {
    // A page number is an offset once the page size is known; without one, a page is a page.
    const implied = page.value * (size.value > 0 ? size.value : 1);
    if (implied > offset) { offset = implied; offsetName = page.name; }
  }
  return { size: size.value, sizeName: size.name, offset, offsetName };
}

/**
 * Rows one caller has asked for, within a window. Nothing is refused on the first large page;
 * what is refused is the thousandth.
 */
class BulkBudget {
  /**
   * @param {number} windowMs
   * @param {number} maxKeys
   */
  constructor(windowMs, maxKeys) {
    this.windowMs = windowMs;
    this.maxKeys = maxKeys;
    this.map = new Map(); // key -> [windowStart, rows]
  }

  /** Add rows and report the total for the window. */
  add(key, rows, now) {
    let e = this.map.get(key);
    if (e === undefined) {
      if (this.map.size >= this.maxKeys && !this._room(now)) return 0;
      e = [now, 0];
      this.map.set(key, e);
    } else if (now - e[0] >= this.windowMs) {
      e[0] = now;
      e[1] = 0;
    }
    e[1] += rows;
    return e[1];
  }

  peek(key, now) {
    const e = this.map.get(key);
    if (e === undefined || now - e[0] >= this.windowMs) return 0;
    return e[1];
  }

  /** Milliseconds until the window of a key starts again. */
  resetMs(key, now) {
    const e = this.map.get(key);
    if (e === undefined) return this.windowMs;
    const left = this.windowMs - (now - e[0]);
    return left > 0 ? left : this.windowMs;
  }

  sweep(now) {
    for (const [k, e] of this.map) if (now - e[0] >= this.windowMs) this.map.delete(k);
  }

  _room(now) {
    const before = this.map.size;
    this.sweep(now);
    if (this.map.size < before) return true;
    const first = this.map.keys().next();
    if (first.done) return false;
    this.map.delete(first.value);
    return true;
  }

  get size() { return this.map.size; }
}

module.exports = { pagination, asNumber, BulkBudget, SIZE_PARAMS, OFFSET_PARAMS, PAGE_PARAMS };
