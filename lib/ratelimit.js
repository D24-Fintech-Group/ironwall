'use strict';

/**
 * In-memory counters for rate limiting and reputation.
 *
 * Everything on the request path is synchronous and O(1). Memory is bounded:
 * each table has a maximum number of keys. When a table is full it gives up the
 * least active keys first, never a busy one before an idle one, so a flood of
 * fresh keys can neither exhaust the heap nor push an attacker's counter out.
 * A gauge that cannot make room reports a new key as being at its limit: losing
 * track of a key must not turn into permission to ignore the cap.
 */

/** Reported for a key a full gauge cannot track: above every configured cap. */
const AT_LIMIT = Number.MAX_SAFE_INTEGER;

/**
 * Sliding-window counter. The count for "the last `windowMs`" is estimated from
 * the current and the previous fixed window, weighted by how far the current
 * window has progressed. Accurate to within a few percent and needs two numbers per key.
 */
class WindowCounter {
  constructor(windowMs, maxKeys) {
    if (!(windowMs > 0)) throw new TypeError('ironwall: rate-limit window must be positive');
    this.windowMs = windowMs;
    this.maxKeys = maxKeys || 100000;
    this.map = new Map(); // key -> [windowIndex, currentCount, previousCount]
  }

  _entry(key, now, create) {
    const idx = Math.floor(now / this.windowMs);
    let e = this.map.get(key);
    if (e === undefined) {
      if (!create) return null;
      if (this.map.size >= this.maxKeys) this._evict(now);
      e = [idx, 0, 0];
      this.map.set(key, e);
      return e;
    }
    if (e[0] !== idx) {
      e[2] = e[0] === idx - 1 ? e[1] : 0;
      e[1] = 0;
      e[0] = idx;
    }
    return e;
  }

  /** Current estimated count without recording a hit. */
  peek(key, now) {
    const e = this._entry(key, now, false);
    if (e === null) return 0;
    const frac = (now % this.windowMs) / this.windowMs;
    return e[1] + e[2] * (1 - frac);
  }

  /**
   * Record `cost` and report whether the key is within `limit`.
   * A rejected hit is not counted, so a client that keeps hammering is not locked out for longer than the window.
   * @returns {{allowed: boolean, count: number, remaining: number, resetMs: number}}
   */
  hit(key, limit, now, cost) {
    const c = cost === undefined ? 1 : cost;
    const e = this._entry(key, now, true);
    const into = now % this.windowMs;
    const frac = into / this.windowMs;
    const est = e[1] + e[2] * (1 - frac);
    if (est + c > limit) {
      return { allowed: false, count: est, remaining: 0, resetMs: this.windowMs - into };
    }
    e[1] += c;
    return { allowed: true, count: est + c, remaining: Math.max(0, Math.floor(limit - est - c)), resetMs: this.windowMs - into };
  }

  /** Add to the counter unconditionally (used for response-based tracking). */
  add(key, now, cost) {
    const e = this._entry(key, now, true);
    e[1] += cost === undefined ? 1 : cost;
    const frac = (now % this.windowMs) / this.windowMs;
    return e[1] + e[2] * (1 - frac);
  }

  reset(key) { this.map.delete(key); }

  /** Drop keys that have been idle for two windows. */
  sweep(now) {
    const idx = Math.floor(now / this.windowMs);
    for (const [k, e] of this.map) if (e[0] < idx - 1) this.map.delete(k);
  }

  /** Weight of an entry in the window that ends now: what peek() would report. */
  _weight(e, idx) {
    if (e[0] === idx) return e[1] + e[2];
    if (e[0] === idx - 1) return e[1];
    return 0;
  }

  _evict(now) {
    this.sweep(now);
    if (this.map.size < this.maxKeys) return;
    const idx = Math.floor(now / this.windowMs);
    const need = Math.max(1, Math.floor(this.maxKeys / 10));
    // Free a tenth of the table in one go: a full scan is affordable only if it is rare.
    const ranked = new Array(this.map.size);
    let i = 0;
    for (const [k, e] of this.map) ranked[i++] = [this._weight(e, idx), k];
    // Lowest first; ties keep insertion order, so the idle and the old go before the busy.
    ranked.sort((a, b) => a[0] - b[0]);
    for (let n = 0; n < need; n++) this.map.delete(ranked[n][1]);
  }

  get size() { return this.map.size; }
}

/**
 * Gauge of concurrent items per key (connections per IP).
 *
 * An entry is dropped as soon as its count reaches zero, so the table only holds
 * keys with something open; an entry that was never released is given up after
 * `idleMs`. A key the table has no room for counts as AT_LIMIT, which is above
 * every cap: filling the table must not buy an attacker an untracked address.
 */
class Gauge {
  constructor(maxKeys, idleMs) {
    this.map = new Map(); // key -> [count, lastMs]
    this.maxKeys = maxKeys || 100000;
    this.idleMs = idleMs || 900000;
  }

  inc(key, now) {
    const t = now === undefined ? Date.now() : now;
    const e = this.map.get(key);
    if (e !== undefined) { e[1] = t; return ++e[0]; }
    if (this.map.size >= this.maxKeys && !this._reclaim(t)) return AT_LIMIT;
    this.map.set(key, [1, t]);
    return 1;
  }

  dec(key) {
    const e = this.map.get(key);
    if (e === undefined) return;
    if (e[0] <= 1) this.map.delete(key); else e[0]--;
  }

  get(key, now) {
    const e = this.map.get(key);
    if (e !== undefined) return e[0];
    if (this.map.size < this.maxKeys) return 0;
    return this._reclaim(now === undefined ? Date.now() : now) ? 0 : AT_LIMIT;
  }

  /**
   * Make room for one key by giving up entries nothing has touched for `idleMs`.
   * Bounded: at most `scan` of the oldest entries are looked at per call.
   * @returns {boolean} whether there is room now
   */
  _reclaim(now, scan) {
    const limit = scan === undefined ? 64 : scan;
    const cut = now - this.idleMs;
    let seen = 0;
    for (const [k, e] of this.map) {
      if (e[0] <= 0 || e[1] <= cut) this.map.delete(k);
      else if (++seen >= limit) break; // insertion order: what follows was touched later
    }
    return this.map.size < this.maxKeys;
  }

  /** Drop every entry that has been idle for longer than `idleMs`. */
  sweep(now) {
    const cut = (now === undefined ? Date.now() : now) - this.idleMs;
    for (const [k, e] of this.map) if (e[0] <= 0 || e[1] <= cut) this.map.delete(k);
  }

  reset(key) { this.map.delete(key); }

  get size() { return this.map.size; }
}

Gauge.AT_LIMIT = AT_LIMIT;

/**
 * Token bucket. A key may spend `capacity` at once and earns it back evenly over `windowMs`,
 * so a burst is allowed and the sustained rate is not. Nothing runs between requests: the
 * bucket is topped up from the time that passed when it is next looked at. A key the table
 * does not hold has a full bucket, which is why an idle key can be dropped at no cost.
 */
class TokenBucket {
  constructor(windowMs, maxKeys) {
    if (!(windowMs > 0)) throw new TypeError('ironwall: token-bucket window must be positive');
    this.windowMs = windowMs;
    this.maxKeys = maxKeys || 100000;
    this.map = new Map(); // key -> [tokens, lastMs]
  }

  /** Tokens the key has now. */
  peek(key, capacity, now) {
    const e = this.map.get(key);
    if (e === undefined) return capacity;
    const t = e[0] + (now - e[1]) * capacity / this.windowMs;
    return t > capacity ? capacity : (t < 0 ? 0 : t);
  }

  /**
   * Spend `cost` tokens. A refused take spends nothing, so hammering does not dig the key in deeper.
   * `count` is what the key has spent of its capacity, as WindowCounter.hit() reports it;
   * `resetMs` is the wait until this take would succeed (refused) or until the bucket is full (allowed).
   * @returns {{allowed: boolean, count: number, remaining: number, resetMs: number}}
   */
  take(key, capacity, now, cost) {
    const c = cost === undefined ? 1 : cost;
    const rate = capacity / this.windowMs;
    let e = this.map.get(key);
    if (e === undefined) {
      if (c > capacity) return { allowed: false, count: 0, remaining: Math.floor(capacity), resetMs: this.windowMs };
      if (this.map.size >= this.maxKeys) this._evict(capacity, now);
      e = [capacity, now];
      this.map.set(key, e);
    } else {
      const t = e[0] + (now - e[1]) * rate;
      // A clock that steps back must not take tokens away; a lowered capacity (pressure) caps what is held.
      if (now > e[1]) { e[0] = t > capacity ? capacity : t; e[1] = now; } else if (e[0] > capacity) e[0] = capacity;
    }
    if (e[0] < c) {
      return { allowed: false, count: capacity - e[0], remaining: 0, resetMs: Math.min(this.windowMs, Math.ceil((c - e[0]) / rate)) };
    }
    e[0] -= c;
    return { allowed: true, count: capacity - e[0], remaining: Math.floor(e[0]), resetMs: Math.ceil((capacity - e[0]) / rate) };
  }

  reset(key) { this.map.delete(key); }

  /** Drop keys that have had a whole window to refill: they are full again. */
  sweep(now) {
    const cut = now - this.windowMs;
    for (const [k, e] of this.map) if (e[1] <= cut) this.map.delete(k);
  }

  _evict(capacity, now) {
    this.sweep(now);
    if (this.map.size < this.maxKeys) return;
    const rate = capacity / this.windowMs;
    const need = Math.max(1, Math.floor(this.maxKeys / 10));
    const ranked = new Array(this.map.size);
    let i = 0;
    for (const [k, e] of this.map) ranked[i++] = [e[0] + (now - e[1]) * rate, k];
    // Fullest first: the keys that spent least lose least by being forgotten.
    ranked.sort((a, b) => b[0] - a[0]);
    for (let n = 0; n < need; n++) this.map.delete(ranked[n][1]);
  }

  get size() { return this.map.size; }
}

/**
 * Concurrency limiter: at most `cap` holders of a key at one time. A Gauge with the test and
 * the increment in one step, so two callers cannot both take the last place. A key the table
 * has no room for is refused, never waved through.
 */
class Concurrency extends Gauge {
  /** @returns {boolean} true when a place was taken; release() must then be called exactly once */
  acquire(key, cap, now) {
    const t = now === undefined ? Date.now() : now;
    const e = this.map.get(key);
    if (e !== undefined) {
      if (e[0] >= cap) return false;
      e[0]++;
      e[1] = t;
      return true;
    }
    if (cap < 1 || (this.map.size >= this.maxKeys && !this._reclaim(t))) return false;
    this.map.set(key, [1, t]);
    return true;
  }

  release(key) { this.dec(key); }

  /** Holders of a key right now. */
  active(key) {
    const e = this.map.get(key);
    return e === undefined ? 0 : e[0];
  }
}

module.exports = { WindowCounter, Gauge, TokenBucket, Concurrency, AT_LIMIT };
