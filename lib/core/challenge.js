'use strict';

/**
 * What a rule in the guard state does to a request.
 *
 * Guarding means the client has to pay a price a real one can pay. The price here is time:
 * the request is answered 429 with a Retry-After, and the same client asking again after
 * that wait is let through for a while. A person or a well-behaved client loses a few
 * seconds once; a tool that fires a thousand variants loses a few seconds for each, and
 * every further finding doubles the wait.
 *
 * An application that can do better (a passkey prompt, a one-time code) supplies `stepUp`
 * in the options; it is asked first.
 */

const FIRST_WAIT_MS = 5000;
const MAX_WAIT_MS = 300000;
const PASS_MS = 600000;
const MAX_TRACKED = 50000;

class Challenge {
  constructor(guard) {
    this.guard = guard;
    /** client + rule family -> { notBefore, until, level } */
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
      if (now >= entry.notBefore) { this.counters.passed++; return false; }
      // Asking again before the wait is over does not shorten it.
      this._answer(ctx, verdict, entry.notBefore - now);
      return true;
    }
    const level = entry === undefined ? 0 : Math.min(entry.level + 1, 8);
    const wait = Math.min(FIRST_WAIT_MS * 2 ** level, MAX_WAIT_MS);
    if (this.waits.size >= MAX_TRACKED) this.waits.delete(this.waits.keys().next().value);
    this.waits.delete(key);
    this.waits.set(key, { notBefore: now + wait, until: now + wait + PASS_MS, level });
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
}

module.exports = { Challenge, FIRST_WAIT_MS, MAX_WAIT_MS, PASS_MS };
