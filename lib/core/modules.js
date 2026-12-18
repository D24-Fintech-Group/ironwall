'use strict';

/**
 * Protection modules.
 *
 * A module is one area of protection (credential headers, money routes, sign-up abuse, ...)
 * in one file under lib/modules/. It declares the rules it can raise and offers hooks; the
 * guard calls the hooks at fixed points of a request and decides what a finding may do
 * (lib/core/policy.js). A module never answers a request itself.
 *
 *   module.exports = {
 *     name: 'key',                       // also its option name: ironwall({ key: {...} })
 *     rules: [ { id, title, spec, certainty, weight, category, status, strikes } ],
 *     configure(options, cfg) {},        // validate options, return the module's settings;
 *                                        // return false to leave the module out
 *     create(guard, settings) {          // one instance per firewall
 *       return {
 *         start(report) {},              // once, before the first request: startup checks
 *         pre(ctx) {},                   // route known, nothing inspected yet -> finding | null
 *         head(ctx) {},                  // after the built-in head checks      -> finding | null
 *         body(ctx, data, kind) {},      // parsed body ('json' | 'form' | 'text') -> finding | null
 *         response(ctx, res, status) {}, // headers about to be sent: may set or remove headers
 *         done(ctx, status) {},          // response finished: learn, count
 *         event(event, ctx) {},          // every decision the firewall reports
 *         sweep(now) {},                 // every 30 s: forget what has expired
 *         api: {}                        // becomes wall.<name>
 *       };
 *     }
 *   };
 *
 * A finding is { id, detail?, status?, strikes?, retryAfter? } with `id` one of the module's
 * rules. A hook that has something to say without wanting to decide calls
 * guard.policy.note(ctx, id, detail) instead and returns null.
 *
 * A hook that throws never takes the application down: the error is reported, and the
 * request goes on unless it is for a critical route, where a check that cannot run is a
 * refusal.
 */

const DEFINITIONS = require('./list');

const HOOKS = ['pre', 'head', 'body', 'response', 'done', 'event', 'sweep', 'start', 'close'];
const CHECK_FAILED = { id: 'guard.check-failed', status: 503, strikes: 0, detail: '' };
/**
 * What a hook chain returns when the request has been answered (refused, or asked to wait).
 * Anything else means "carry on": a finding that only records does not stop the checks that
 * come after it, so a module in learn can never hide the rest of the firewall.
 */
const ANSWERED = Object.freeze({ answered: true });

class Modules {
  /**
   * @param {object} guard
   * @param {object} options user options, keyed by module name
   */
  constructor(guard, options) {
    this.guard = guard;
    this.instances = new Map();
    this.api = {};
    for (const h of HOOKS) this[h + 'Hooks'] = [];
    for (const def of DEFINITIONS) {
      const given = options ? options[def.name] : undefined;
      if (given === false) continue;
      const settings = typeof def.configure === 'function' ? def.configure(given === true ? undefined : given, guard.cfg) : (given || {});
      if (settings === false) continue;
      if (Array.isArray(def.rules)) guard.policy.register(def.rules, def.name);
      const inst = def.create(guard, settings) || {};
      this.instances.set(def.name, inst);
      if (inst.api !== undefined) this.api[def.name] = inst.api;
      for (const h of HOOKS) if (typeof inst[h] === 'function') this[h + 'Hooks'].push({ name: def.name, fn: inst[h].bind(inst) });
    }
    this.hasDone = this.doneHooks.length !== 0;
    this.hasBody = this.bodyHooks.length !== 0;
    this.hasResponse = this.responseHooks.length !== 0;
    this.hasEvent = this.eventHooks.length !== 0;
  }

  /** The names every module answers to as an option. */
  static names() { return DEFINITIONS.map((d) => d.name); }

  _failed(e, name, ctx) {
    this.guard._internalError(e, 'module:' + name);
    // A check that cannot run is no reason to turn a visitor away, except where a miss costs money.
    return ctx !== null && ctx.tier === 'critical' && this.guard.cfg.failOpen !== 'always' ? CHECK_FAILED : null;
  }

  /**
   * Run a hook chain. Every finding is judged where it is raised, so a module that only
   * records does not stop the modules behind it or the built-in checks that follow.
   * @returns {object|null} ANSWERED when the request has been answered, null otherwise
   */
  _first(list, ctx, a, b) {
    for (let i = 0; i < list.length; i++) {
      let finding = null;
      try { finding = list[i].fn(ctx, a, b) || null; } catch (e) { finding = this._failed(e, list[i].name, ctx); }
      if (finding === null) continue;
      if (this.guard._decide(ctx, finding)) return ANSWERED;
    }
    return null;
  }

  pre(ctx) { return this.preHooks.length === 0 ? null : this._first(this.preHooks, ctx); }

  head(ctx) { return this.headHooks.length === 0 ? null : this._first(this.headHooks, ctx); }

  body(ctx, data, kind) { return this._first(this.bodyHooks, ctx, data, kind); }

  response(ctx, res, status) {
    for (let i = 0; i < this.responseHooks.length; i++) {
      try { this.responseHooks[i].fn(ctx, res, status); } catch (e) { this._failed(e, this.responseHooks[i].name, null); }
    }
  }

  done(ctx, status) {
    for (let i = 0; i < this.doneHooks.length; i++) {
      try { this.doneHooks[i].fn(ctx, status); } catch (e) { this._failed(e, this.doneHooks[i].name, null); }
    }
  }

  event(event, ctx) {
    for (let i = 0; i < this.eventHooks.length; i++) {
      try { this.eventHooks[i].fn(event, ctx); } catch (e) { this._failed(e, this.eventHooks[i].name, null); }
    }
  }

  sweep(now) {
    for (let i = 0; i < this.sweepHooks.length; i++) {
      try { this.sweepHooks[i].fn(now); } catch (e) { this._failed(e, this.sweepHooks[i].name, null); }
    }
  }

  /** The firewall is shutting down: every module writes what it keeps and lets go of its timers. */
  close() {
    for (let i = 0; i < this.closeHooks.length; i++) {
      try { this.closeHooks[i].fn(); } catch (e) { this._failed(e, this.closeHooks[i].name, null); }
    }
  }

  /** Run every module's startup checks. `report` collects what they find. */
  start(report) {
    for (let i = 0; i < this.startHooks.length; i++) {
      try { this.startHooks[i].fn(report); } catch (e) { this._failed(e, this.startHooks[i].name, null); }
    }
  }
}

module.exports = { Modules, HOOKS, ANSWERED };
