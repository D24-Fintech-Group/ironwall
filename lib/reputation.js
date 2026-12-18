'use strict';

/**
 * Per-source reputation: strikes that decay over time, and bans whose duration
 * escalates with each repeat offence.
 *
 * An attacker who probes for a bypass pays for every blocked attempt. A handful
 * of blocked payloads is enough to lose access for minutes, then hours, then days,
 * which is what limits automated and AI-driven payload mutation.
 */

class Reputation {
  /**
   * @param {object} opts
   * @param {number} opts.strikeLimit points at which a source is banned
   * @param {number} opts.halfLifeMs strikes lose half their weight after this long
   * @param {number[]} opts.banDurationsMs duration of the 1st, 2nd, 3rd... ban
   * @param {number} opts.maxKeys upper bound on tracked sources
   * @param {number} opts.forgetMs offence history is forgotten after this long without strikes
   */
  constructor(opts) {
    this.strikeLimit = opts.strikeLimit;
    this.halfLifeMs = opts.halfLifeMs;
    this.banDurationsMs = opts.banDurationsMs;
    this.maxKeys = opts.maxKeys || 100000;
    this.forgetMs = opts.forgetMs || 7 * 86400000;
    this.map = new Map(); // key -> { points, last, offences, until, reason }
  }

  /** @returns {number} ban expiry (ms epoch), or 0 when not banned */
  bannedUntil(key, now) {
    const e = this.map.get(key);
    if (e === undefined || e.until === 0) return 0;
    if (e.until <= now) { e.until = 0; return 0; }
    return e.until;
  }

  /**
   * Add strike points. Returns ban details when this strike caused a ban.
   * @returns {{banned: boolean, until: number, points: number, offences: number}}
   */
  strike(key, points, reason, now) {
    let e = this.map.get(key);
    if (e === undefined) {
      if (this.map.size >= this.maxKeys) this._evict(now);
      e = { points: 0, last: now, offences: 0, until: 0, reason: '' };
      this.map.set(key, e);
    } else if (e.points > 0) {
      const dt = now - e.last;
      if (dt > 0) e.points *= Math.pow(0.5, dt / this.halfLifeMs);
    }
    e.last = now;
    e.points += points;
    e.reason = reason;
    // Decay shaves a hair off earlier strikes within milliseconds; offences that add up to the limit must still count as reaching it.
    if (e.points >= this.strikeLimit - 0.05 && e.until <= now) {
      const d = this.banDurationsMs[Math.min(e.offences, this.banDurationsMs.length - 1)];
      e.offences++;
      e.points = 0;
      e.until = now + d;
      return { banned: true, until: e.until, points: 0, offences: e.offences };
    }
    return { banned: false, until: e.until > now ? e.until : 0, points: e.points, offences: e.offences };
  }

  ban(key, durationMs, reason, now) {
    let e = this.map.get(key);
    if (e === undefined) {
      if (this.map.size >= this.maxKeys) this._evict(now);
      e = { points: 0, last: now, offences: 0, until: 0, reason: '' };
      this.map.set(key, e);
    }
    e.until = now + durationMs;
    e.reason = reason || 'manual';
    e.last = now;
    return e.until;
  }

  unban(key) {
    const e = this.map.get(key);
    if (e === undefined) return false;
    const was = e.until !== 0;
    e.until = 0; e.points = 0;
    return was;
  }

  /** Currently banned sources. */
  list(now) {
    const out = [];
    for (const [key, e] of this.map) if (e.until > now) out.push({ key, until: e.until, reason: e.reason, offences: e.offences });
    return out;
  }

  sweep(now) {
    for (const [k, e] of this.map) {
      if (e.until > now) continue;
      if (now - e.last > this.forgetMs) this.map.delete(k);
    }
  }

  _evict(now) {
    this.sweep(now);
    if (this.map.size < this.maxKeys) return;
    // Prefer to forget sources that are not banned; banned entries are kept as long as possible.
    let n = Math.max(1, Math.floor(this.maxKeys / 10));
    for (const [k, e] of this.map) { if (e.until <= now) { this.map.delete(k); if (--n === 0) return; } }
    for (const k of this.map.keys()) { this.map.delete(k); if (--n === 0) return; }
  }

  get size() { return this.map.size; }
}

module.exports = { Reputation };
