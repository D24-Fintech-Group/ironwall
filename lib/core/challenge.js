'use strict';

/**
 * What a rule in the guard state does to a request.
 *
 * Guarding means the client has to pay a price a real one can pay. The price here is time:
 * the request is answered 429 with a Retry-After, and the same client asking again after
 * that wait is let through for a handful of further findings. A person or a well-behaved
 * client loses a few seconds once; a tool that fires a thousand variants spends that
 * handful at once and pays again, and every wait it earns is twice the last one.
 *
 * An application that can do better (a passkey prompt, a one-time code) supplies `stepUp`
 * in the options; it is asked first.
 */

const FIRST_WAIT_MS = 5000;
const MAX_WAIT_MS = 300000;
const PASS_MS = 600000;
// How many further findings one wait buys. A person who was stopped once trips the same family
// a few more times while finding their way around; a tool that fires variants spends this in
// milliseconds and pays the next, longer wait. Without a budget the first wait would be the
// only one a client ever paid for ten minutes.
const PASS_USES = 5;
const MAX_TRACKED = 50000;
const EVICT_SAMPLE = 64;

class Challenge {
  constructor(guard) {
    this.guard = guard;
    /** client + rule family -> { notBefore, until, level, left } */
    this.waits = new Map();
    this.counters = { asked: 0, passed: 0 };
  }

  static family(id) {
    const dot = id.indexOf('.');
    return dot === -1 ? id : id.slice(0, dot);
  }

  /**
   * Deal with a guarded finding.
   * @returns {boolean} true when the request has been answered, false when it may go on
   */
  handle(ctx, verdict) {
    const guard = this.guard;
    const stepUp = guard.cfg.stepUp;
    if (typeof stepUp === 'function' && ctx.res !== null) {
      let outcome;
      try { outcome = stepUp(ctx.req, ctx.res, { rule: verdict.id, detail: verdict.detail || '', tier: ctx.tier, risk: ctx.risk }); } catch (e) { guard._internalError(e, 'stepUp'); }
      // true: the application has verified the user and the request goes on.
      // false: the application has answered the request itself (a prompt, a redirect).
      if (outcome === true) { this.counters.passed++; return false; }
      if (outcome === false) { ctx.refused = true; this.counters.asked++; return true; }
    }
    const now = Date.now();
    const key = ctx.ipKey + '|' + Challenge.family(verdict.id);
    const entry = this.waits.get(key);
    if (entry !== undefined && now < entry.until) {
      if (now >= entry.notBefore && entry.left > 0) { entry.left--; this.counters.passed++; return false; }
      // Asking again before the wait is over does not shorten it.
      if (now < entry.notBefore) { this._answer(ctx, verdict, entry.notBefore - now); return true; }
      // The pass is spent: what follows is charged at the next level up.
    }
    const level = entry === undefined ? 0 : Math.min(entry.level + 1, 8);
    const wait = Math.min(FIRST_WAIT_MS * 2 ** level, MAX_WAIT_MS);
    if (this.waits.size >= MAX_TRACKED) this._evict(now);
    this.waits.delete(key);
    this.waits.set(key, { notBefore: now + wait, until: now + wait + PASS_MS, level, left: PASS_USES });
    this._answer(ctx, verdict, wait);
    return true;
  }

  _answer(ctx, verdict, waitMs) {
    this.counters.asked++;
    this.guard._refuse(ctx, { id: verdict.id, status: 429, strikes: 0, detail: verdict.detail || '', retryAfter: waitMs, reported: true, guard: true }, true);
  }

  sweep(now) {
    for (const [key, entry] of this.waits) if (now >= entry.until) this.waits.delete(key);
  }

  /**
   * Make room without letting a client choose whose state goes. One caller with an IPv6 /48 can
   * mint fifty thousand keys, so dropping the oldest insertion would hand it every other client's
   * escalation level back at zero. What is given up instead is the cheapest entry among the
   * oldest ones: a level nobody has climbed costs one finding to recreate, a high one took
   * repeated waits to earn.
   */
  _evict(now) {
    for (const [key, entry] of this.waits) if (now >= entry.until) this.waits.delete(key);
    if (this.waits.size < MAX_TRACKED) return;
    let victim = '';
    let lowest = Infinity;
    let seen = 0;
    for (const [key, entry] of this.waits) {
      if (entry.level < lowest) { lowest = entry.level; victim = key; if (lowest === 0) break; }
      if (++seen >= EVICT_SAMPLE) break;
    }
    this.waits.delete(victim);
  }
}

module.exports = { Challenge, FIRST_WAIT_MS, MAX_WAIT_MS, PASS_MS, PASS_USES };
