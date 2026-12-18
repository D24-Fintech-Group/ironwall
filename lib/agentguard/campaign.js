'use strict';

/**
 * What one actor is doing across requests: the campaign view.
 *
 * A single request rarely proves that the sender is a machine working through an attack
 * plan. A sequence does: several attack families inside a few minutes, the same payload
 * coming back in another encoding right after it was refused, new endpoints touched faster
 * than a person can read them, request intervals a hand cannot produce. Each of those adds
 * points to the actor's campaign score; once the score passes the flag threshold the actor
 * is flagged, and a flagged actor gets one fixed answer whatever it sends (AIDEF-04), so
 * nothing it tries teaches it anything.
 *
 * Memory is bounded: one small record per actor, one entry per first-seen route or
 * parameter, both in tables with a maximum size and a sweep.
 */

const { fnv1a } = require('../util');

/** Attack stages, in the order an intrusion goes through them (AIDEF-07). */
const STAGE = { probe: 1, guess: 2, inject: 4, access: 8 };
const STAGE_NAMES = ['probe', 'guess', 'inject', 'access'];

/** How long a flag lasts, per repeat offence. */
const FLAG_MS = [900000, 3600000, 21600000, 86400000];

/** Percent-decoding for the fingerprint: three layers is more than any real client sends. */
function decodeLayers(text) {
  let cur = text;
  for (let i = 0; i < 3; i++) {
    if (cur.indexOf('%') === -1 && cur.indexOf('+') === -1 && cur.indexOf('\\u') === -1) break;
    let next;
    try { next = decodeURIComponent(cur.replace(/\+/g, ' ')); } catch (_) { next = cur.replace(/\+/g, ' '); }
    if (next.indexOf('\\u') !== -1) next = next.replace(/\\u00([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

/**
 * A fingerprint of what a request carried, made so that the same payload in another
 * encoding, another case or another order of its parts gives the same value.
 * @returns {number} 0 when there is nothing worth fingerprinting
 */
function fingerprint(text) {
  if (typeof text !== 'string' || text.length === 0) return 0;
  const body = decodeLayers(text.length > 4096 ? text.slice(0, 4096) : text).toLowerCase();
  const words = [];
  let cur = '';
  for (let i = 0; i < body.length; i++) {
    const c = body.charCodeAt(i);
    // letters and digits build a token; a digit run becomes "0" so that 1=1 and 7=7 match
    if (c >= 97 && c <= 122) cur += body[i];
    else if (c >= 48 && c <= 57) cur += '0';
    else { if (cur.length >= 2 && words.indexOf(cur) === -1) words.push(cur); cur = ''; }
    if (words.length >= 48) break;
  }
  if (cur.length >= 2 && words.indexOf(cur) === -1) words.push(cur);
  if (words.length === 0) return 0;
  words.sort();
  return fnv1a(words.slice(0, 16).join(' ')) >>> 0;
}

/**
 * The surface of a request an attacker varies: its path, its query and its text body.
 * The body is what the module itself kept while inspecting it; the core keeps none.
 */
function surface(ctx) {
  let text = ctx.pathDecoded || '';
  if (ctx.query) text += ' ' + ctx.query;
  if (typeof ctx.agentguardText === 'string' && ctx.agentguardText.length !== 0) text += ' ' + ctx.agentguardText;
  return text;
}

function newRecord(now) {
  return {
    first: now, seen: now, gap: 0, n: 0, mean: 0, m2: 0,   // pacing (Welford over intervals)
    score: 0, scoreAt: now, stages: 0, chain: null,
    cats: null,                                            // attack categories seen, with their time
    prints: null,                                          // fingerprints of payloads already refused
    seq: null,                                             // the ordered rule ids that refused them
    docs: 0, undoc: 0, assets: 0, pages: 0,                // documentation harvesting, crawl shape
    tmpl: '', lastId: -1, step: 0, run: 0,                 // sequential-resource walk
    errs: 0, errAt: now, shapes: 0,                        // error harvesting
    newRoutes: 0, routeAt: now, newParams: 0,
    noted: 0
  };
}

class Campaign {
  /**
   * @param {object} o
   * @param {number} o.windowMs how long evidence stays relevant
   * @param {number} o.flagScore score at which an actor is flagged
   * @param {number} o.noteScore score at which the score itself becomes a signal
   * @param {number} o.maxActors upper bound on tracked actors
   */
  constructor(o) {
    this.windowMs = o.windowMs;
    this.flagScore = o.flagScore;
    this.noteScore = o.noteScore;
    this.maxActors = o.maxActors;
    this.actors = new Map();   // actor key -> record
    this.firsts = new Map();   // "actor|route" / "actor|p:name" / "actor|e:shape" -> last seen
    this.flags = new Map();    // actor key or address key -> flag entry
    this.flagIps = new Set();  // address keys with a flag: the cheap test on the hot path
    this.campaigns = new Map();// sequence hash -> { ips: Set, at: number }
    this.offences = new Map(); // actor key -> how many times it has been flagged
    this.counters = { flagged: 0, replays: 0, campaigns: 0 };
  }

  /** The record for an actor, created on first sight, with the interval statistics updated. */
  touch(key, now) {
    let rec = this.actors.get(key);
    if (rec === undefined) {
      if (this.actors.size >= this.maxActors) this._evict(now);
      rec = newRecord(now);
      this.actors.set(key, rec);
      return rec;
    }
    const gap = now - rec.seen;
    rec.seen = now;
    // Welford over the gaps between requests: a machine keeps them equal, a person does not.
    if (gap > 0 && gap < 120000) {
      rec.n++;
      const d = gap - rec.mean;
      rec.mean += d / rec.n;
      rec.m2 += d * (gap - rec.mean);
    }
    rec.gap = gap;
    return rec;
  }

  /** Has this actor been seen with this route, parameter or error shape before? */
  firstTime(key, what, now) {
    const k = key + '|' + what;
    if (this.firsts.has(k)) { this.firsts.set(k, now); return false; }
    if (this.firsts.size >= this.maxActors * 4) this._evictFirsts();
    this.firsts.set(k, now);
    return true;
  }

  /**
   * Add to an actor's campaign score. The score decays by falling back to zero once the
   * actor has been quiet for a window: evidence has to be recent to count.
   * @returns {number} the score after the addition
   */
  add(rec, points, now) {
    if (now - rec.scoreAt > this.windowMs) rec.score = 0;
    rec.scoreAt = now;
    rec.score += points;
    return rec.score;
  }

  /** Record an attack category for the variety count (AIDEF-02). @returns {number} distinct categories */
  category(rec, name, now) {
    if (rec.cats === null) rec.cats = new Map();
    const cats = rec.cats;
    for (const [c, at] of cats) if (now - at > this.windowMs) cats.delete(c);
    if (!cats.has(name) && cats.size >= 16) return cats.size;
    cats.set(name, now);
    return cats.size;
  }

  /** Record which stage of an intrusion this was. @returns {number} how many distinct stages */
  stage(rec, name, now) {
    const bit = STAGE[name];
    if (bit === undefined || (rec.stages & bit) !== 0) return this._stageCount(rec);
    if (now - rec.scoreAt > this.windowMs) rec.stages = 0;
    rec.stages |= bit;
    if (rec.chain === null) rec.chain = [];
    if (rec.chain.length < 4) rec.chain.push(name);
    return this._stageCount(rec);
  }

  _stageCount(rec) {
    let n = 0;
    for (let i = 0; i < 4; i++) if ((rec.stages & (1 << i)) !== 0) n++;
    return n;
  }

  /** Remember the payload that was just refused, and the rule that refused it. */
  refused(rec, print, ruleId) {
    rec.refusals = (rec.refusals || 0) + 1;
    if (print !== 0) {
      if (rec.prints === null) rec.prints = [];
      if (rec.prints.indexOf(print) === -1) {
        rec.prints.push(print);
        if (rec.prints.length > 8) rec.prints.shift();
      }
    }
    if (rec.seq === null) rec.seq = [];
    if (rec.seq[rec.seq.length - 1] !== ruleId) {
      rec.seq.push(ruleId);
      if (rec.seq.length > 6) rec.seq.shift();
    }
  }

  /** Is this the payload that was already refused, in another dress? (AIDEF-03) */
  isReplay(rec, print) {
    return print !== 0 && rec.prints !== null && rec.prints.indexOf(print) !== -1;
  }

  /**
   * Link addresses that send the same ordered sequence of payloads (AIDEF-09).
   * @returns {number} how many address blocks share this sequence
   */
  link(rec, ipKey, now) {
    if (rec.seq === null || rec.seq.length < 3 || ipKey === '') return 0;
    const hash = fnv1a(rec.seq.join('>')) >>> 0;
    let c = this.campaigns.get(hash);
    if (c === undefined) {
      if (this.campaigns.size >= 4096) {
        for (const [h, v] of this.campaigns) { if (now - v.at > this.windowMs) this.campaigns.delete(h); }
        if (this.campaigns.size >= 4096) this.campaigns.delete(this.campaigns.keys().next().value);
      }
      c = { ips: new Set(), at: now, hash };
      this.campaigns.set(hash, c);
    }
    if (now - c.at > this.windowMs) { c.ips.clear(); }
    c.at = now;
    if (c.ips.size < 64) c.ips.add(ipKey);
    return c.ips.size;
  }

  /** Every address block that has sent one campaign's sequence. */
  members(rec) {
    if (rec.seq === null || rec.seq.length < 3) return [];
    const c = this.campaigns.get(fnv1a(rec.seq.join('>')) >>> 0);
    return c === undefined ? [] : Array.from(c.ips);
  }

  /** The flag on an actor, or null. */
  flagOf(key, now) {
    const f = this.flags.get(key);
    if (f === undefined) return null;
    if (now >= f.until) { this.flags.delete(key); this.flagIps.delete(key); return null; }
    return f;
  }

  /**
   * Flag an actor: from now on every request of theirs gets the same answer.
   * The duration rises with each repeat, and one incident id covers the whole campaign.
   * @returns {object} the flag entry
   */
  flag(keys, reason, rule, detail, now, incidentOf) {
    const main = keys[0];
    const level = Math.min((this.offences.get(main) || 0), FLAG_MS.length - 1);
    const until = now + FLAG_MS[level];
    const existing = this.flags.get(main);
    const entry = {
      until, reason, rule, detail, level,
      incident: existing !== undefined ? existing.incident : incidentOf(main + ':' + level),
      at: now, hits: existing !== undefined ? existing.hits : 0
    };
    this.offences.set(main, level + 1);
    if (this.offences.size > this.maxActors) this.offences.delete(this.offences.keys().next().value);
    for (const k of keys) {
      if (typeof k !== 'string' || k === '') continue;
      if (this.flags.size >= this.maxActors && !this.flags.has(k)) this._evictFlags(now);
      this.flags.set(k, entry);
    }
    this.counters.flagged++;
    return entry;
  }

  /** Flag an address block that a campaign links to an already flagged one. */
  flagIp(ipKey, entry) {
    if (this.flags.has(ipKey)) return false;
    this.flags.set(ipKey, entry);
    this.flagIps.add(ipKey);
    return true;
  }

  clear(key) {
    const had = this.flags.delete(key);
    this.flagIps.delete(key);
    this.actors.delete(key);
    return had;
  }

  sweep(now) {
    for (const [k, f] of this.flags) if (now >= f.until) { this.flags.delete(k); this.flagIps.delete(k); }
    const cut = now - this.windowMs * 2;
    for (const [k, rec] of this.actors) if (rec.seen < cut) this.actors.delete(k);
    for (const [k, at] of this.firsts) if (at < cut) this.firsts.delete(k);
    for (const [h, c] of this.campaigns) if (now - c.at > this.windowMs * 2) this.campaigns.delete(h);
    if (this.offences.size > this.maxActors) this._evictOffences();
  }

  _evict(now) {
    this.sweep(now);
    if (this.actors.size < this.maxActors) return;
    // Insertion order: the oldest tenth goes, so a flood of new actors cannot push out a busy one
    // without the table being full of recent arrivals in the first place.
    const need = Math.max(1, Math.floor(this.maxActors / 10));
    let n = 0;
    for (const k of this.actors.keys()) { this.actors.delete(k); if (++n >= need) break; }
  }

  _evictFirsts() {
    const need = Math.max(1, Math.floor(this.firsts.size / 10));
    let n = 0;
    for (const k of this.firsts.keys()) { this.firsts.delete(k); if (++n >= need) break; }
  }

  _evictFlags(now) {
    for (const [k, f] of this.flags) if (now >= f.until) { this.flags.delete(k); this.flagIps.delete(k); }
    if (this.flags.size < this.maxActors) return;
    const k = this.flags.keys().next().value;
    this.flags.delete(k);
    this.flagIps.delete(k);
  }

  _evictOffences() {
    const need = Math.max(1, Math.floor(this.offences.size / 10));
    let n = 0;
    for (const k of this.offences.keys()) { this.offences.delete(k); if (++n >= need) break; }
  }

  get size() { return this.actors.size; }
}

module.exports = { Campaign, fingerprint, surface, decodeLayers, STAGE, STAGE_NAMES, FLAG_MS };
