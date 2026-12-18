'use strict';

/**
 * The counters the auth module learns with.
 *
 * Everything here is bounded: a table has a maximum number of keys, a key remembers a
 * maximum number of distinct values, and a key nobody has touched for a window is dropped
 * by the sweep. A flood of fresh accounts or fresh addresses can therefore cost memory up
 * to a fixed ceiling and no more. Losing track of a key never grants permission: a key that
 * was evicted starts again at zero, which is the same position an unseen client is in.
 */

/**
 * How many distinct values a key was seen with inside one window, and how the attempts for
 * that key ended. "Eight different account names from this client, two of which succeeded."
 *
 * The window is tumbling: when a key is touched more than `windowMs` after its window
 * started, the window restarts. That costs a little accuracy at the boundary and keeps the
 * whole entry to one object and one Set.
 */
class DistinctWindow {
  /**
   * @param {number} windowMs length of the window
   * @param {number} maxKeys maximum keys in the table
   * @param {number} maxValues maximum distinct values remembered per key
   */
  constructor(windowMs, maxKeys, maxValues) {
    this.windowMs = windowMs;
    this.maxKeys = maxKeys;
    this.maxValues = maxValues;
    this.map = new Map();
  }

  _entry(key, now, create) {
    let e = this.map.get(key);
    if (e === undefined) {
      if (!create) return null;
      if (this.map.size >= this.maxKeys) this._evict(now);
      e = { at: now, values: new Set(), ok: 0, bad: 0, over: 0 };
      this.map.set(key, e);
      return e;
    }
    if (now - e.at > this.windowMs) {
      e.at = now;
      e.values.clear();
      e.ok = 0; e.bad = 0; e.over = 0;
    }
    return e;
  }

  /**
   * Count one attempt.
   * @param {string} key
   * @param {string} value the thing whose variety matters (an account, a client), '' for none
   * @param {boolean} ok whether the attempt succeeded
   * @returns {{at: number, values: Set<string>, ok: number, bad: number, over: number}}
   */
  add(key, value, ok, now) {
    const e = this._entry(key, now, true);
    if (value !== '') {
      if (e.values.has(value)) { /* already counted */ }
      else if (e.values.size < this.maxValues) e.values.add(value);
      else e.over++; // beyond what is remembered: still counted, no longer named
    }
    if (ok) e.ok++; else e.bad++;
    return e;
  }

  /** The entry for a key without counting anything, or null. */
  get(key, now) { return this._entry(key, now, false); }

  /** Distinct values seen for a key in the current window. */
  distinct(key, now) {
    const e = this._entry(key, now, false);
    return e === null ? 0 : e.values.size + e.over;
  }

  sweep(now) {
    for (const [k, e] of this.map) if (now - e.at > this.windowMs) this.map.delete(k);
  }

  _evict(now) {
    this.sweep(now);
    if (this.map.size < this.maxKeys) return;
    // Still full: give up a tenth of the table, oldest insertion first.
    let drop = Math.max(1, Math.floor(this.maxKeys / 10));
    for (const k of this.map.keys()) {
      this.map.delete(k);
      if (--drop <= 0) break;
    }
  }

  get size() { return this.map.size; }
}

/**
 * Short-lived marks against a key: "this address is in a credential-stuffing run until
 * 10:42". Bounded and swept; a mark that has expired is gone the next time it is read.
 */
class Marks {
  constructor(maxKeys) {
    this.maxKeys = maxKeys;
    this.map = new Map();
  }

  set(key, value, until) {
    if (this.map.size >= this.maxKeys && !this.map.has(key)) {
      // Oldest insertion first; every entry carries its own expiry, so none is kept by age alone.
      const first = this.map.keys().next();
      if (!first.done) this.map.delete(first.value);
    }
    this.map.delete(key);
    this.map.set(key, { value, until });
    return value;
  }

  get(key, now) {
    const e = this.map.get(key);
    if (e === undefined) return null;
    if (now >= e.until) { this.map.delete(key); return null; }
    return e.value;
  }

  delete(key) { return this.map.delete(key); }

  sweep(now) {
    for (const [k, e] of this.map) if (now >= e.until) this.map.delete(k);
  }

  get size() { return this.map.size; }
}

module.exports = { DistinctWindow, Marks };
