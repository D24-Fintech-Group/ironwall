'use strict';

/**
 * Counters and histograms for the firewall.
 *
 * Everything here is synchronous, allocation-free on the request path and bounded: the
 * per-rule table has a maximum number of keys and gives up the least recently used first,
 * and every histogram has a fixed set of buckets, so a flood of new rule ids or of slow
 * requests cannot grow the heap.
 */

// Bucket upper bounds. Fixed at construction: a histogram never grows with traffic.
const MICRO_BOUNDS = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 50000];
const MILLI_BOUNDS = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 30000];

const MAX_RULES = 1000;
const MAX_CATEGORIES = 64;
const SAMPLES_PER_CATEGORY = 64;

class Histogram {
  /** @param {number[]} bounds ascending bucket upper bounds; the last bucket is "everything above" */
  constructor(bounds) {
    this.bounds = bounds;
    this.counts = new Float64Array(bounds.length + 1);
    this.count = 0;
    this.sum = 0;
    this.max = 0;
  }

  observe(value) {
    const v = value < 0 ? 0 : value;
    const b = this.bounds;
    let i = 0;
    // Linear scan over at most 12 numbers: faster than a binary search at this size.
    while (i < b.length && v > b[i]) i++;
    this.counts[i]++;
    this.count++;
    this.sum += v;
    if (v > this.max) this.max = v;
  }

  /** Bucket upper bound at which `q` of the observations have been seen (coarse by design). */
  quantile(q) {
    if (this.count === 0) return 0;
    const target = this.count * q;
    let seen = 0;
    for (let i = 0; i < this.counts.length; i++) {
      seen += this.counts[i];
      if (seen >= target) return i < this.bounds.length ? this.bounds[i] : this.max;
    }
    return this.max;
  }

  snapshot() {
    const buckets = [];
    let cumulative = 0;
    for (let i = 0; i < this.bounds.length; i++) {
      cumulative += this.counts[i];
      buckets.push({ le: this.bounds[i], count: cumulative });
    }
    buckets.push({ le: Infinity, count: this.count });
    return {
      count: this.count,
      sum: Math.round(this.sum * 1000) / 1000,
      max: Math.round(this.max * 1000) / 1000,
      p50: this.quantile(0.5),
      p95: this.quantile(0.95),
      p99: this.quantile(0.99),
      buckets
    };
  }
}

/** Per-attack-category time from the first finding against a source to the block that followed. */
class TimeToBlock {
  constructor() {
    this.map = new Map(); // category -> { count, sum, max, samples: Float64Array, at }
  }

  observe(category, ms) {
    let e = this.map.get(category);
    if (e === undefined) {
      if (this.map.size >= MAX_CATEGORIES) return;
      e = { count: 0, sum: 0, max: 0, samples: new Float64Array(SAMPLES_PER_CATEGORY), at: 0 };
      this.map.set(category, e);
    }
    e.count++;
    e.sum += ms;
    if (ms > e.max) e.max = ms;
    e.samples[e.at] = ms;
    e.at = (e.at + 1) % SAMPLES_PER_CATEGORY;
  }

  snapshot() {
    const out = [];
    for (const [category, e] of this.map) {
      const n = Math.min(e.count, SAMPLES_PER_CATEGORY);
      const vals = Array.prototype.slice.call(e.samples, 0, n).sort((a, b) => a - b);
      out.push({
        category,
        count: e.count,
        p50: n === 0 ? 0 : Math.round(vals[Math.floor(n * 0.5)] || vals[n - 1]),
        p95: n === 0 ? 0 : Math.round(vals[Math.min(n - 1, Math.floor(n * 0.95))]),
        max: Math.round(e.max)
      });
    }
    return out.sort((a, b) => b.count - a.count);
  }
}

class Metrics {
  constructor(now) {
    this.startedAt = now;
    this.requests = 0;        // requests this module saw before anything was scanned
    this.inspected = 0;       // requests that finished with a status
    this.blocked = 0;
    this.guarded = 0;
    this.learned = 0;         // findings recorded in learn state: reported, not enforced
    this.bans = 0;
    this.unbans = 0;
    this.faults = 0;
    this.challengesPassed = 0; // a client that was guarded and later succeeded
    this.status = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
    this.events = { reported: 0, stored: 0, deduped: 0, sampledOut: 0, dropped: 0 };
    this.head = new Histogram(MICRO_BOUNDS);     // microseconds of inspection before the body
    this.body = new Histogram(MICRO_BOUNDS);     // microseconds of inspection including the body
    this.request = new Histogram(MILLI_BOUNDS);  // milliseconds from inspection to response end
    this.timeToBlock = new TimeToBlock();
    this.rules = new Map();   // rule id -> [block, guard, learn, lastSeenMs]
    this.lastRequestAt = 0;
    this.lastEventAt = 0;
  }

  /** Count one finding for its rule. `action` is 'block', 'guard' or 'learn'. */
  rule(id, action, now) {
    let e = this.rules.get(id);
    if (e === undefined) {
      if (this.rules.size >= MAX_RULES) this._evict();
      e = [0, 0, 0, now];
      this.rules.set(id, e);
    }
    if (action === 'block') e[0]++;
    else if (action === 'guard') e[1]++;
    else e[2]++;
    e[3] = now;
  }

  /** Make room by forgetting a tenth of the table, least recently seen first. */
  _evict() {
    const ranked = [];
    for (const [k, e] of this.rules) ranked.push([e[3], k]);
    ranked.sort((a, b) => a[0] - b[0]);
    const need = Math.max(1, Math.floor(MAX_RULES / 10));
    for (let i = 0; i < need && i < ranked.length; i++) this.rules.delete(ranked[i][1]);
  }

  countStatus(status) {
    if (status >= 500) this.status['5xx']++;
    else if (status >= 400) this.status['4xx']++;
    else if (status >= 300) this.status['3xx']++;
    else if (status >= 200) this.status['2xx']++;
  }

  ruleRows() {
    const rows = [];
    for (const [rule, e] of this.rules) rows.push({ rule, block: e[0], guard: e[1], learn: e[2], lastSeen: e[3] });
    return rows.sort((a, b) => (b.block + b.guard + b.learn) - (a.block + a.guard + a.learn));
  }

  snapshot(now) {
    const decisions = this.blocked + this.guarded + this.learned;
    return {
      startedAt: new Date(this.startedAt).toISOString(),
      uptimeMs: now - this.startedAt,
      requests: this.requests,
      inspected: this.inspected,
      decisions,
      blocked: this.blocked,
      guarded: this.guarded,
      learned: this.learned,
      bans: this.bans,
      unbans: this.unbans,
      faults: this.faults,
      blockRate: this.requests === 0 ? 0 : Math.round((this.blocked / this.requests) * 10000) / 10000,
      status: Object.assign({}, this.status),
      events: Object.assign({}, this.events),
      byRule: this.ruleRows(),
      latency: { headMicros: this.head.snapshot(), bodyMicros: this.body.snapshot(), requestMillis: this.request.snapshot() },
      timeToBlockMs: this.timeToBlock.snapshot(),
      falsePositive: {
        guarded: this.guarded,
        passedAfterGuard: this.challengesPassed,
        // Of the clients the firewall held back, the share that came back and were served.
        recoveryRate: this.guarded === 0 ? 0 : Math.round((this.challengesPassed / this.guarded) * 10000) / 10000
      },
      lastRequestAt: this.lastRequestAt === 0 ? null : new Date(this.lastRequestAt).toISOString(),
      lastEventAt: this.lastEventAt === 0 ? null : new Date(this.lastEventAt).toISOString()
    };
  }
}

module.exports = { Metrics, Histogram, TimeToBlock, MICRO_BOUNDS, MILLI_BOUNDS, MAX_RULES };
