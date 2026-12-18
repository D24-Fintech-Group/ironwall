'use strict';

/**
 * Alert rules over the event stream.
 *
 * One event is not news; a hundred of them in a minute is. A rule counts the events that
 * match it inside a time window, per group (the whole service, or one client), and fires
 * once when the count crosses its threshold. It does not fire again while it is active:
 * an attack that lasts an hour is one alert, not sixty thousand. When the window goes by
 * under the threshold the alert resolves, and the rule can fire again.
 *
 * Rules are data. Memory is bounded: a fixed number of groups per rule, a fixed ring of
 * timestamps per group.
 */

const RING = 64;
const MAX_GROUPS = 200;

/** The rules that are on with no configuration. Thresholds are per minute. */
const DEFAULT_RULES = [
  { id: 'obs.block-storm', title: 'many requests refused', match: { type: 'decision', action: 'block' }, group: 'global', threshold: 50, windowMs: 60000, severity: 'high' },
  { id: 'obs.repeat-attacker', title: 'one client refused again and again', match: { type: 'decision', action: 'block' }, group: 'client', threshold: 10, windowMs: 60000, severity: 'medium' },
  { id: 'obs.ban-storm', title: 'many sources banned', match: { type: 'ban' }, group: 'global', threshold: 10, windowMs: 60000, severity: 'high' },
  { id: 'obs.fault-burst', title: 'checks are failing', match: { type: 'fault' }, group: 'global', threshold: 5, windowMs: 60000, severity: 'high' },
  { id: 'obs.auth-failures', title: 'sign-in failures', match: { type: 'auth', action: 'observe', signal: 'auth.failed' }, group: 'global', threshold: 20, windowMs: 60000, severity: 'medium' },
  { id: 'obs.access-denied', title: 'the application is refusing access', match: { type: 'access' }, group: 'client', threshold: 20, windowMs: 60000, severity: 'low' },
  { id: 'obs.log-dropped', title: 'security events are being dropped', match: { type: 'gap' }, group: 'global', threshold: 1, windowMs: 300000, severity: 'medium' }
];

function matches(rule, rec) {
  const m = rule.match;
  if (m.type !== undefined && m.type !== rec.type) return false;
  if (m.action !== undefined && m.action !== rec.action) return false;
  if (m.signal !== undefined && m.signal !== rec.signal) return false;
  if (m.category !== undefined && m.category !== rec.category) return false;
  if (m.severity !== undefined && m.severity !== rec.severity) return false;
  return true;
}

class Alerts {
  /**
   * @param {Array<object>} rules
   * @param {{onAlert: Function}} hooks called with the alert record when one fires or resolves
   */
  constructor(rules, hooks) {
    this.rules = rules;
    this.hooks = hooks || {};
    this.state = new Map(); // ruleId -> Map(group -> { ring: Float64Array, at, count, active, firedAt, peak })
    this.fired = 0;
    this.resolved = 0;
  }

  _group(rule, rec) {
    if (rule.group === 'client') return rec.client.key || rec.client.ip || 'unknown';
    return 'global';
  }

  _slot(ruleId, group) {
    let byGroup = this.state.get(ruleId);
    if (byGroup === undefined) { byGroup = new Map(); this.state.set(ruleId, byGroup); }
    let s = byGroup.get(group);
    if (s === undefined) {
      if (byGroup.size >= MAX_GROUPS) {
        // Forget the quietest group: a busy one must never be pushed out by fresh keys.
        let worst = null;
        let worstAt = Infinity;
        for (const [k, v] of byGroup) if (!v.active && v.lastAt < worstAt) { worstAt = v.lastAt; worst = k; }
        if (worst === null) return null;
        byGroup.delete(worst);
      }
      s = { ring: new Float64Array(RING), at: 0, filled: 0, active: false, firedAt: 0, peak: 0, lastAt: 0 };
      byGroup.set(group, s);
    }
    return s;
  }

  /** Count how many timestamps in the ring are inside the window. */
  static _within(slot, now, windowMs) {
    let n = 0;
    for (let i = 0; i < slot.filled; i++) if (now - slot.ring[i] <= windowMs) n++;
    return n;
  }

  /**
   * Feed one record. Returns the alerts that fired because of it (usually none).
   * @returns {Array<object>}
   */
  observe(rec, now) {
    let out = null;
    for (const rule of this.rules) {
      if (!matches(rule, rec)) continue;
      const group = this._group(rule, rec);
      const slot = this._slot(rule.id, group);
      if (slot === null) continue;
      slot.ring[slot.at] = now;
      slot.at = (slot.at + 1) % RING;
      if (slot.filled < RING) slot.filled++;
      slot.lastAt = now;
      const count = Alerts._within(slot, now, rule.windowMs);
      if (count > slot.peak) slot.peak = count;
      if (slot.active || count < rule.threshold) continue;
      slot.active = true;
      slot.firedAt = now;
      this.fired++;
      const alert = this._record(rule, group, count, 'firing', rec, now);
      if (out === null) out = [];
      out.push(alert);
      if (typeof this.hooks.onAlert === 'function') this.hooks.onAlert(alert);
    }
    return out === null ? [] : out;
  }

  /** Resolve alerts whose window has gone by below the threshold. */
  sweep(now) {
    const out = [];
    for (const rule of this.rules) {
      const byGroup = this.state.get(rule.id);
      if (byGroup === undefined) continue;
      for (const [group, slot] of byGroup) {
        const count = Alerts._within(slot, now, rule.windowMs);
        if (slot.active && count < rule.threshold) {
          slot.active = false;
          slot.peak = 0;
          this.resolved++;
          const alert = this._record(rule, group, count, 'resolved', null, now);
          out.push(alert);
          if (typeof this.hooks.onAlert === 'function') this.hooks.onAlert(alert);
        } else if (!slot.active && count === 0 && now - slot.lastAt > rule.windowMs * 4) {
          byGroup.delete(group);
        }
      }
    }
    return out;
  }

  _record(rule, group, count, state, rec, now) {
    return {
      rule: rule.id,
      title: rule.title,
      severity: rule.severity,
      state,
      group,
      count,
      threshold: rule.threshold,
      windowMs: rule.windowMs,
      since: new Date(now).toISOString(),
      signal: rec === null ? '' : rec.signal,
      correlationId: rec === null ? '' : rec.correlationId
    };
  }

  /** Every alert that is firing now. */
  active() {
    const out = [];
    for (const rule of this.rules) {
      const byGroup = this.state.get(rule.id);
      if (byGroup === undefined) continue;
      for (const [group, slot] of byGroup) {
        if (slot.active) out.push({ rule: rule.id, title: rule.title, severity: rule.severity, group, count: slot.peak, threshold: rule.threshold, since: new Date(slot.firedAt).toISOString() });
      }
    }
    return out;
  }
}

/**
 * Validate user rules and put them with the built-in ones.
 * @param {Array<object>|undefined} extra
 * @param {boolean} includeDefaults
 */
function buildRules(extra, includeDefaults) {
  const rules = includeDefaults === false ? [] : DEFAULT_RULES.map((r) => Object.assign({}, r, { match: Object.assign({}, r.match) }));
  if (extra === undefined) return rules;
  if (!Array.isArray(extra)) throw new TypeError('ironwall: obs.alerts.rules must be an array of alert rules');
  for (const r of extra) {
    if (r === null || typeof r !== 'object') throw new TypeError('ironwall: an alert rule must be an object');
    if (typeof r.id !== 'string' || r.id === '') throw new TypeError('ironwall: an alert rule needs an id');
    if (!(r.threshold > 0)) throw new TypeError('ironwall: alert rule ' + r.id + ' needs a positive threshold');
    if (!(r.windowMs > 0)) throw new TypeError('ironwall: alert rule ' + r.id + ' needs a positive windowMs');
    if (r.match === null || typeof r.match !== 'object') throw new TypeError('ironwall: alert rule ' + r.id + ' needs a match object');
    if (r.group !== undefined && r.group !== 'global' && r.group !== 'client') throw new TypeError('ironwall: alert rule ' + r.id + ' group must be "global" or "client"');
    const i = rules.findIndex((x) => x.id === r.id);
    const rule = {
      id: r.id, title: typeof r.title === 'string' ? r.title : r.id, match: Object.assign({}, r.match),
      group: r.group || 'global', threshold: r.threshold, windowMs: r.windowMs,
      severity: typeof r.severity === 'string' ? r.severity : 'medium'
    };
    if (i === -1) rules.push(rule); else rules[i] = rule;
  }
  return rules;
}

module.exports = { Alerts, DEFAULT_RULES, buildRules };
