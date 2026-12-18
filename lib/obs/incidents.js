'use strict';

/**
 * The last decisions taken about each client, so that an operator who is asked "what did
 * this address do?" has an answer without a log search, and so that an incident can be
 * exported as one object: timeline, rules, accounts touched.
 *
 * Bounded twice over: a fixed number of clients, and a fixed number of records each, kept
 * in a ring. Idle clients are forgotten on the sweep. Nothing here grows with traffic.
 */

const MAX_CATEGORIES_PER_CLIENT = 16;

class Incidents {
  /**
   * @param {{maxClients?: number, perClient?: number, idleMs?: number}} [opts]
   */
  constructor(opts) {
    const o = opts || {};
    this.maxClients = o.maxClients || 500;
    this.perClient = o.perClient || 20;
    this.idleMs = o.idleMs || 900000;
    this.map = new Map(); // key -> entry
    this.records = 0;
  }

  get size() { return this.map.size; }

  _entry(key, now) {
    let e = this.map.get(key);
    if (e === undefined) {
      if (this.map.size >= this.maxClients) this._evict(now);
      e = {
        key,
        first: now,
        last: now,
        ring: new Array(this.perClient),
        at: 0,
        total: 0,
        blocked: 0,
        guarded: 0,
        learned: 0,
        lastGuardAt: 0,
        firstSeen: new Map(), // attack category -> when this client was first seen doing it
        accounts: [],
        rules: new Map()
      };
      this.map.set(key, e);
    }
    e.last = now;
    return e;
  }

  /**
   * Record one decision against a client.
   * @returns {object} the client's entry
   */
  add(key, rec, now) {
    const e = this._entry(key, now);
    e.ring[e.at] = rec;
    e.at = (e.at + 1) % this.perClient;
    e.total++;
    this.records++;
    if (rec.action === 'block') e.blocked++;
    else if (rec.action === 'guard') { e.guarded++; e.lastGuardAt = now; }
    else e.learned++;
    const n = e.rules.get(rec.signal);
    if (n === undefined) { if (e.rules.size < 32) e.rules.set(rec.signal, 1); } else e.rules.set(rec.signal, n + 1);
    if (rec.client.actor !== '' && e.accounts.length < 8 && !e.accounts.includes(rec.client.actor)) e.accounts.push(rec.client.actor);
    return e;
  }

  /**
   * When this client was first seen in this attack category, recording it when it is new.
   * @returns {number} epoch milliseconds
   */
  firstSeen(key, category, now) {
    const e = this._entry(key, now);
    const at = e.firstSeen.get(category);
    if (at !== undefined) return at;
    if (e.firstSeen.size < MAX_CATEGORIES_PER_CLIENT) e.firstSeen.set(category, now);
    return now;
  }

  /** Was this client held back by a guard decision in the last `withinMs`? */
  wasGuarded(key, now, withinMs) {
    const e = this.map.get(key);
    return e !== undefined && e.lastGuardAt !== 0 && now - e.lastGuardAt <= withinMs;
  }

  /** The client got through after being guarded: the hold is not counted twice. */
  clearGuard(key) {
    const e = this.map.get(key);
    if (e !== undefined) e.lastGuardAt = 0;
  }

  /** The timeline of one client, oldest record first. */
  get(key) {
    const e = this.map.get(key);
    if (e === undefined) return null;
    return {
      key: e.key,
      first: new Date(e.first).toISOString(),
      last: new Date(e.last).toISOString(),
      decisions: e.total,
      blocked: e.blocked,
      guarded: e.guarded,
      learned: e.learned,
      rules: Array.from(e.rules, ([rule, count]) => ({ rule, count })).sort((a, b) => b.count - a.count),
      accounts: e.accounts.slice(),
      timeline: this._timeline(e)
    };
  }

  _timeline(e) {
    const out = [];
    for (let i = 0; i < this.perClient; i++) {
      const rec = e.ring[(e.at + i) % this.perClient];
      if (rec !== undefined) out.push(rec);
    }
    return out;
  }

  /** One line per client, busiest last activity first. */
  list(limit) {
    const rows = [];
    for (const e of this.map.values()) {
      rows.push({
        key: e.key,
        first: new Date(e.first).toISOString(),
        last: new Date(e.last).toISOString(),
        decisions: e.total,
        blocked: e.blocked,
        guarded: e.guarded,
        learned: e.learned,
        topRule: e.rules.size === 0 ? '' : Array.from(e.rules).sort((a, b) => b[1] - a[1])[0][0]
      });
    }
    rows.sort((a, b) => (a.last < b.last ? 1 : -1));
    return limit === undefined ? rows : rows.slice(0, limit);
  }

  sweep(now) {
    for (const [k, e] of this.map) if (now - e.last > this.idleMs) this.map.delete(k);
  }

  /** Make room: the least recently active clients go first. */
  _evict(now) {
    this.sweep(now);
    if (this.map.size < this.maxClients) return;
    const ranked = [];
    for (const [k, e] of this.map) ranked.push([e.last, k]);
    ranked.sort((a, b) => a[0] - b[0]);
    const need = Math.max(1, Math.floor(this.maxClients / 10));
    for (let i = 0; i < need && i < ranked.length; i++) this.map.delete(ranked[i][1]);
  }
}

module.exports = { Incidents };
