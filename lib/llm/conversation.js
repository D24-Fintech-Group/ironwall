'use strict';

/**
 * Multi-turn tracking. A single message that scores 3 is not an attack; the same user
 * sending twelve of them in one conversation is working their way towards one. Scores
 * decay with a half-life so that a long, well-behaved conversation forgets an early
 * borderline message.
 */

const { parseDuration } = require('../util');

class Conversations {
  /**
   * @param {{halfLife?: string|number, threshold?: number, maxKeys?: number, forget?: string|number}} [opts]
   */
  constructor(opts) {
    const o = opts || {};
    this.halfLifeMs = parseDuration(o.halfLife, 600000);
    this.threshold = o.threshold === undefined ? 12 : o.threshold;
    this.maxKeys = o.maxKeys || 50000;
    this.forgetMs = parseDuration(o.forget, 3600000);
    this.map = new Map();
  }

  get size() { return this.map.size; }

  _decay(e, now) {
    const dt = now - e.at;
    if (dt > 0 && e.score > 0) {
      e.score *= Math.pow(0.5, dt / this.halfLifeMs);
      if (e.score < 0.01) e.score = 0;
    }
    e.at = now;
    return e;
  }

  /**
   * Add the score of one message to a conversation.
   * @returns {{total: number, turns: number, blocked: boolean}}
   */
  add(key, score, now) {
    const t = now === undefined ? Date.now() : now;
    const k = String(key);
    let e = this.map.get(k);
    if (e === undefined) {
      if (this.map.size >= this.maxKeys) this._evict(t);
      e = { score: 0, turns: 0, at: t };
      this.map.set(k, e);
    } else {
      this.map.delete(k);
      this.map.set(k, this._decay(e, t));
    }
    e.turns++;
    if (score > 0) e.score += score;
    return { total: e.score, turns: e.turns, blocked: e.score >= this.threshold };
  }

  /** @returns {{total: number, turns: number, blocked: boolean}} */
  peek(key, now) {
    const e = this.map.get(String(key));
    if (e === undefined) return { total: 0, turns: 0, blocked: false };
    const t = now === undefined ? Date.now() : now;
    const score = e.score * Math.pow(0.5, (t - e.at) / this.halfLifeMs);
    return { total: score < 0.01 ? 0 : score, turns: e.turns, blocked: score >= this.threshold };
  }

  reset(key) { this.map.delete(String(key)); }

  clear() { this.map.clear(); }

  sweep(now) {
    const t = now === undefined ? Date.now() : now;
    for (const [k, e] of this.map) {
      if (t - e.at > this.forgetMs) this.map.delete(k);
    }
  }

  _evict(now) {
    // Insertion order is least-recently-touched first: drop the tenth of the table that
    // has been quiet longest, and anything that has already decayed to nothing.
    let drop = Math.max(1, Math.floor(this.maxKeys / 10));
    for (const [k, e] of this.map) {
      if (drop <= 0) break;
      if (now - e.at > this.forgetMs || e.score * Math.pow(0.5, (now - e.at) / this.halfLifeMs) < 0.01) {
        this.map.delete(k);
        drop--;
      }
    }
    while (drop > 0 && this.map.size >= this.maxKeys) {
      const first = this.map.keys().next();
      if (first.done) break;
      this.map.delete(first.value);
      drop--;
    }
  }
}

module.exports = { Conversations };
