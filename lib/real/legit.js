'use strict';

/**
 * The probably-legitimate report.
 *
 * Some of what a firewall stops is not an attack: a health check that trips a limit, a
 * signed-in customer whose support message reads like SQL, a search engine. Every refusal
 * and every challenge of a client that looks like a real one is kept here, with the reason
 * it looks real and the one line of configuration that would let it through, so that the
 * team finds out from a report and not from a customer.
 *
 * Bounded: one entry per client, rule and route, the least recently seen dropped first.
 */

const R = require('../core/request');
const { neverExempt, leafName } = require('./fields');

const QUOTE = /['\\]/g;

function q(text) { return "'" + String(text).replace(QUOTE, '') + "'"; }

/**
 * The one line that would let this client through.
 * @param {object} event the firewall's event
 * @param {object} ctx
 * @param {string} kind why the client looks legitimate
 * @returns {string}
 */
function fixFor(event, ctx, kind) {
  const rule = event.reason;
  const route = R.routeKey(ctx);
  if (kind === 'health' || kind === 'probe') return 'allowlist: [' + q(ctx.ip) + ']   // your own health checker: never counted, never inspected';
  if (rule === 'rate.limit' || rule === 'rate.route-limit') {
    if (kind === 'internal') return 'allowlist: [' + q(ctx.ip) + ']   // or trustProxy, when this address is a proxy in front of the application';
    return 'routes: { ' + q(route) + ': { rateLimit: { max: 600, window: \'1m\' } } }   // a limit this client stays under';
  }
  if (rule === 'bot.ai-crawler' || rule === 'bot.ai-crawler-limit') return 'aiCrawlers: { allow: [' + q(event.detail || 'the crawler') + '] }';
  if (rule.startsWith('csrf.')) {
    const origin = R.header(ctx, 'origin');
    return 'csrf: { origins: [' + q(typeof origin === 'string' && origin.length <= 200 ? origin : 'https://the-origin-that-calls-you') + '] }';
  }
  if (rule.startsWith('auth.')) return 'authLimit: { max: 20 }   // or let the application lock the account instead of the address';
  if (rule === 'input.password-shape') return 'send the password as a string (real.passwordLength.max sets the longest that is accepted)';
  if (rule === 'risk.guard' || rule === 'risk.block') {
    const led = /led by ([a-z0-9][\w.-]{0,80})/i.exec(event.detail || '');
    return 'rules: { modes: { ' + q(led === null ? rule : led[1]) + ': \'learn\' } }   // the signal that led the score';
  }
  const m = Array.isArray(event.matches) && event.matches.length !== 0 ? event.matches[0] : null;
  if (m !== null && (m.location === 'body' || m.location === 'query') && typeof m.parameter === 'string' && m.parameter.length !== 0 && m.parameter !== 'body') {
    const field = leafName(m.parameter);
    if (neverExempt(field)) return 'no exemption exists for a credential or identifier field (' + field + '): the client must send a valid value';
    return 'real: { prose: [' + q(route + ' ' + m.location + '.' + field) + '] }   // if this field is free text; otherwise real: { relax: { ' + q(route + ' ' + m.location + '.' + field) + ': [' + q(m.rule) + '] } }';
  }
  if (event.action === 'guard') return 'rules: { modes: { ' + q(rule) + ': \'learn\' } }   // report it without asking the client to wait';
  return 'routes: { ' + q(route) + ': { rules: { modes: { ' + q(rule) + ': \'learn\' } } } }   // report it on this route without refusing';
}

class LegitReport {
  /** @param {number} max entries kept */
  constructor(max) {
    this.max = max;
    /** key -> entry */
    this.entries = new Map();
    this.events = 0;
    this.changed = false;
  }

  /**
   * @param {{client: string, kind: string, why: string, rule: string, action: string, route: string, fix: string}} item
   */
  record(item, now) {
    const key = item.client + '|' + item.rule + '|' + item.route;
    let e = this.entries.get(key);
    if (e === undefined) {
      if (this.entries.size >= this.max) this.entries.delete(this.entries.keys().next().value);
      e = { client: item.client, kind: item.kind, why: item.why, rule: item.rule, action: item.action, route: item.route, fix: item.fix, count: 0, first: now, last: now };
    } else this.entries.delete(key); // re-inserted below: the most recently seen is dropped last
    e.count++;
    e.last = now;
    e.action = item.action;
    this.entries.set(key, e);
    this.events++;
    this.changed = true;
  }

  /** Every entry, the most frequent first. */
  list() {
    return [...this.entries.values()].sort((a, b) => b.count - a.count || b.last - a.last).map((e) => ({
      client: e.client, kind: e.kind, why: e.why, rule: e.rule, action: e.action, route: e.route, count: e.count,
      first: new Date(e.first).toISOString(), last: new Date(e.last).toISOString(), fix: e.fix
    }));
  }

  /** One line for the startup report. */
  summary() {
    if (this.entries.size === 0) return 'nothing stopped so far looks like a real client';
    const top = this.list()[0];
    return this.events + ' refusals or challenges of ' + this.entries.size + ' client/rule pairs look legitimate; most frequent: ' + top.rule + ' on ' + top.route +
      ' (' + top.why + ', ' + top.count + ' times). Fix: ' + top.fix;
  }
}

module.exports = { LegitReport, fixFor };
