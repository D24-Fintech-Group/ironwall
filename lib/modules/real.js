'use strict';

/**
 * Real users and real programs are never stuck.
 *
 * What this module adds to the firewall is restraint:
 *
 *   - a password is never scanned and never logged (lib/real/fields.js);
 *   - a field that takes free text records a signature match instead of refusing it, and one
 *     named field can have one named rule left out; credentials and identifiers never can;
 *   - operator syntax a framework uses by design is let through where the framework documents it;
 *   - health checks, load-balancer probes and verified search-engine crawlers are recognised
 *     for what they are (lib/real/automation.js);
 *   - whatever was stopped although it looks like a real client is listed with the line of
 *     configuration that lets it through (lib/real/legit.js).
 *
 * It never refuses a request for who or where the client is. Its only refusal is a password
 * field that does not hold a string of a valid length.
 */

const R = require('../core/request');
const { classify, parseIp } = require('../ip');
const fields = require('../real/fields');
const { Automation, INFRA_CLASSES } = require('../real/automation');
const { LegitReport, fixFor } = require('../real/legit');

const OPTION_KEYS = new Set(['passwordFields', 'passwordLength', 'prose', 'relax', 'conventions', 'healthPaths', 'crawlers', 'resolver', 'dnsTimeoutMs', 'reportSize']);
const FIELD_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
// Deepest documented Strapi filter: filters[$and][0][$not][views][$between][0].
const STRAPI_NESTING = 8;
const RULE_ID = /^[a-z0-9][a-z0-9._-]{0,80}$/;
const FIRST_HOUR_MS = 3600000;
// Requests of one client that the actor module has seen without evidence of an attack, before it counts as a history.
const CLEAN_HISTORY = 50;

function fail(message) { throw new TypeError('ironwall: ' + message); }

function stringList(value, where) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((x) => typeof x !== 'string')) fail(where + ' must be an array of strings');
  if (value.length > 500) fail(where + ' has more than 500 entries');
  return value;
}

/** Is the Strapi package installed where the application runs? Resolved, never loaded. */
function strapiInstalled() {
  try {
    require.resolve('@strapi/strapi/package.json', { paths: [process.cwd()] });
    return true;
  } catch (_) {
    return false;
  }
}

module.exports = {
  name: 'real',

  rules: [
    { id: 'input.password-shape', title: 'a password field that does not hold a string of a valid length', spec: ['REAL-11'],
      certainty: 'confirmed', category: 'input', status: 400, strikes: 0, weight: 100 },
    { id: 'input.prose-match', title: 'a signature matched in a field that takes free text: recorded, decided where the value is used', spec: ['REAL-12', 'SIG-35'],
      certainty: 'app', category: 'injection', weight: 15 },
    { id: 'real.spoofed-crawler', title: 'claims a search-engine crawler\'s name from an address that operator does not own; no browser sends that name', spec: ['REAL-06'],
      certainty: 'strong', category: 'automation', weight: 40 }
  ],

  configure(options) {
    const o = options === undefined || options === null ? {} : options;
    if (typeof o !== 'object' || Array.isArray(o)) fail('real must be an object');
    for (const k of Object.keys(o)) if (!OPTION_KEYS.has(k)) fail('unknown option real.' + k);

    const passwordFields = stringList(o.passwordFields, 'real.passwordFields');
    for (const name of passwordFields) {
      if (!FIELD_NAME.test(name)) fail('real.passwordFields: "' + name + '" is not a field name');
      if (fields.neverExempt(name)) fail('real.passwordFields: "' + name + '" names a credential or an identifier; those are always inspected');
    }
    const passwordLength = { min: 0, max: fields.PASSWORD_MAX };
    if (o.passwordLength !== undefined) {
      const pl = o.passwordLength;
      if (pl === null || typeof pl !== 'object' || Array.isArray(pl)) fail('real.passwordLength must be { min, max }');
      for (const k of Object.keys(pl)) {
        if (k !== 'min' && k !== 'max') fail('unknown option real.passwordLength.' + k);
        if (!Number.isInteger(pl[k]) || pl[k] < 0 || pl[k] > 65536) fail('real.passwordLength.' + k + ' must be a whole number from 0 to 65536');
        passwordLength[k] = pl[k];
      }
      if (passwordLength.max < 8 || passwordLength.min > passwordLength.max) fail('real.passwordLength needs min <= max and max >= 8');
    }

    const prose = stringList(o.prose, 'real.prose').map((line, i) => fields.parseFieldSpec(line, 'real.prose[' + i + ']'));
    const relax = [];
    if (o.relax !== undefined) {
      if (o.relax === null || typeof o.relax !== 'object' || Array.isArray(o.relax)) fail('real.relax must be an object of field to rule ids');
      for (const key of Object.keys(o.relax)) {
        const ids = stringList(o.relax[key], 'real.relax["' + key + '"]');
        if (ids.length === 0) fail('real.relax["' + key + '"] names no rule');
        for (const id of ids) if (!RULE_ID.test(id)) fail('real.relax["' + key + '"]: "' + id + '" is not a rule id');
        relax.push({ spec: fields.parseFieldSpec(key, 'real.relax key'), rules: new Set(ids) });
      }
    }

    let conventions = null; // null: find out at startup
    if (o.conventions !== undefined) {
      conventions = stringList(o.conventions, 'real.conventions');
      for (const c of conventions) if (!fields.CONVENTIONS.includes(c)) fail('real.conventions: unknown convention "' + c + '" (known: ' + fields.CONVENTIONS.join(', ') + ')');
    }

    const healthPaths = stringList(o.healthPaths, 'real.healthPaths').map((p) => {
      if (p.charCodeAt(0) !== 47 || p.length > 128 || /[?#\s]/.test(p)) fail('real.healthPaths: "' + p + '" must be a path such as "/internal/alive"');
      return p.toLowerCase();
    });
    if (o.crawlers !== undefined && typeof o.crawlers !== 'boolean') fail('real.crawlers must be true or false');
    let resolver = null;
    if (o.resolver !== undefined) {
      resolver = o.resolver;
      if (resolver === null || typeof resolver !== 'object' || typeof resolver.reverse !== 'function' || typeof resolver.resolve4 !== 'function' || typeof resolver.resolve6 !== 'function') {
        fail('real.resolver must offer reverse(address), resolve4(name) and resolve6(name), each returning a promise');
      }
    }
    const dnsTimeoutMs = o.dnsTimeoutMs === undefined ? 2000 : o.dnsTimeoutMs;
    if (!Number.isInteger(dnsTimeoutMs) || dnsTimeoutMs < 50 || dnsTimeoutMs > 10000) fail('real.dnsTimeoutMs must be a whole number from 50 to 10000');
    const reportSize = o.reportSize === undefined ? 200 : o.reportSize;
    if (!Number.isInteger(reportSize) || reportSize < 10 || reportSize > 5000) fail('real.reportSize must be a whole number from 10 to 5000');

    return { passwordFields, passwordLength, prose, relax, conventions, healthPaths, crawlers: o.crawlers !== false, resolver, dnsTimeoutMs, reportSize };
  },

  create(guard, settings) {
    // A relaxed rule that does not exist is a typing mistake that would silently relax nothing.
    if (settings.relax.length !== 0 && typeof guard.rules === 'function') {
      const known = new Set();
      for (const r of guard.rules()) { known.add(r.id); known.add(r.category); }
      for (const item of settings.relax) for (const id of item.rules) if (!known.has(id)) fail('real.relax: there is no rule or rule category "' + id + '"');
    }
    const found = settings.conventions === null && strapiInstalled();
    const strapi = settings.conventions === null ? found : settings.conventions.includes('strapi');
    // A convention says what shape the application's own clients send. Strapi's documented
    // filter syntax nests seven levels (filters[$and][0][$not][views][$between][0]), deeper than
    // the structural limit an unknown application gets, so the limit follows the convention.
    if (strapi && guard.cfg.limits.fieldNesting < STRAPI_NESTING) guard.cfg.limits.fieldNesting = STRAPI_NESTING;
    const policy = new fields.FieldPolicy(guard, {
      passwordFields: settings.passwordFields, passwordLength: settings.passwordLength, prose: settings.prose, relax: settings.relax, strapi
    });
    // lib/body.js asks this object about every field of a body and of the query string.
    guard.fields = policy;
    const auto = new Automation(guard, settings);
    const legit = new LegitReport(settings.reportSize);
    const crawlers = settings.crawlers;
    const startedAt = Date.now();
    let startup = null; // the startup report and this module's line in it
    let line = null;

    /** Why a stopped client looks like a real one, or null. */
    const looksLegit = (ctx) => {
      if (ctx.realKnown === 'health' || ctx.realKnown === 'probe') return { kind: ctx.realKnown, client: ctx.ip, why: 'a health check from your own infrastructure' };
      if (ctx.realKnown === 'crawler') return { kind: 'crawler', client: ctx.ip, why: 'a verified ' + ctx.realCrawler + ' crawler' };
      const who = R.identity(guard, ctx);
      if (who !== null) {
        const standing = who.staff ? 'a signed-in member of staff' : (who.verified ? 'a signed-in, verified customer' : 'a signed-in user');
        // The account is named by a keyed hash: the report is read by more people than the user table.
        return { kind: 'user', client: 'user:' + R.hmac(guard, 'user\n' + who.user), why: standing };
      }
      if (ctx.ipObj !== null && ctx.ipObj !== undefined && INFRA_CLASSES.has(classify(ctx.ipObj))) return { kind: 'internal', client: ctx.ip, why: 'an address inside your own network' };
      const actor = guard.modules.instances.get('actor');
      if (actor !== undefined && actor.api !== undefined && typeof actor.api.standing === 'function') {
        const s = actor.api.standing(ctx);
        if (s !== null && s !== undefined && s.clean === true && s.requests >= CLEAN_HISTORY) return { kind: 'history', client: ctx.ip, why: 'a client with ' + s.requests + ' earlier requests and no evidence of an attack' };
      }
      if (ctx.realKnown === 'uptime') return { kind: 'uptime', client: ctx.ip, why: 'an uptime probe of a health path' };
      return null;
    };

    return {
      start(report) {
        startup = report;
        report.add({ module: 'real', level: 'ok', check: 'password fields', detail: policy.passwordNorm.size + ' field names are never scanned and never logged; type and length (0-' + policy.passwordMax + ') only' });
        report.add({ module: 'real', level: strapi ? 'ok' : 'info', check: 'framework conventions',
          detail: strapi ? 'Strapi filter operators are accepted in filters/populate and nowhere else' + (found ? ' (found @strapi/strapi)' : '') : 'no framework with operator syntax found; every "$" operator is refused' });
        report.add({ module: 'real', level: 'ok', check: 'known automation',
          detail: 'health checks on ' + auto.healthPaths.size / 2 + ' paths from internal addresses are not counted; ' + (crawlers ? auto.table.size + ' crawlers are verified in the background' : 'crawler verification is off') });
        const marked = policy.global.body.size + policy.global.query.size + policy.scoped.length;
        const learning = guard.modules.instances.get('learn') !== undefined;
        if (marked === 0) {
          report.decision({
            id: 'real.prose-fields', module: 'real',
            question: 'Which fields take free text from people (support messages, comments, reviews)?',
            suggestion: 'real: { prose: [\'POST /support/tickets body.message\'] }',
            evidence: learning ? 'none marked; fields the learning store sees as long free text are treated as prose once learned' : 'none marked and nothing learns them: a signature match in any field is refused'
          });
        } else report.add({ module: 'real', level: 'ok', check: 'prose and relaxed fields', detail: marked + ' marked; credentials, tokens, identifiers and headers cannot be' });
        report.add({ module: 'real', level: 'info', check: 'probably legitimate', detail: legit.summary() });
        line = report.findings[report.findings.length - 1];
      },

      pre(ctx) {
        const req = ctx.req;
        const method = req.method;
        if (method === 'GET' || method === 'HEAD') {
          const kind = auto.probe(ctx);
          if (kind !== '') {
            ctx.realKnown = kind;
            // The server's own health checker is not a client: nothing about it is counted, whatever the limits say.
            if (kind !== 'uptime' && req.headers['content-length'] === undefined && req.headers['transfer-encoding'] === undefined) ctx.limited = false;
            return null;
          }
        }
        if (crawlers) {
          const ua = req.headers['user-agent'];
          if (typeof ua === 'string' && ua.length <= 512) {
            const name = auto.claim(ua);
            if (name !== null) {
              const state = auto.status(name, ctx);
              if (state === 'verified') { ctx.realKnown = 'crawler'; ctx.realCrawler = name; } else
              if (state === 'spoofed') guard.policy.note(ctx, 'real.spoofed-crawler', name);
            }
          }
        }
        return null;
      },

      event(event, ctx) {
        if ((event.action !== 'block' && event.action !== 'guard') || ctx === null || ctx === undefined || ctx.req === null) return;
        const who = looksLegit(ctx);
        if (who === null) return;
        legit.record({ client: who.client, kind: who.kind, why: who.why, rule: event.reason, action: event.action, route: R.routeKey(ctx), fix: fixFor(event, ctx, who.kind) }, ctx.now);
      },

      sweep(now) {
        auto.sweep(now);
        // The startup report is what the team reads in the first hour: keep this module's line in it current.
        if (line !== null && legit.changed && now - startedAt <= FIRST_HOUR_MS) {
          legit.changed = false;
          line.level = 'warn';
          line.detail = legit.summary();
          const top = legit.list()[0];
          startup.decision({
            id: 'real.probably-legitimate', module: 'real',
            question: 'Clients that look legitimate are being stopped. Are they?',
            suggestion: top.fix, evidence: top.rule + ' on ' + top.route + ': ' + top.why + ', ' + top.count + ' times; wall.real.report() lists all of them'
          });
        }
      },

      api: {
        /** Refusals and challenges of clients that look legitimate, each with the line that lets it through. */
        report() {
          const entries = legit.list();
          return { generatedAt: new Date().toISOString(), events: legit.events, clients: entries.length, summary: legit.summary(), entries };
        },
        /** Counters: what was recognised, verified and exempted. */
        stats() {
          return Object.assign({}, policy.counters, auto.counters, { conventions: strapi ? ['strapi'] : [], trackedCrawlerClaims: auto.checked.size, reported: legit.entries.size });
        },
        /** Is a field with this name treated as a password (never scanned, never logged)? */
        isPasswordField(name) { return typeof name === 'string' && policy.isPassword(fields.leafName(name)); },
        /**
         * Check a crawler claim now, off the request path (forward-confirmed reverse DNS).
         * @returns {Promise<'verified'|'spoofed'|'unknown'|'none'>} 'none': the User-Agent claims no crawler that can be verified
         */
        async verifyCrawler(userAgent, address) {
          const name = typeof userAgent === 'string' ? auto.claim(userAgent.slice(0, 512)) : null;
          const ip = parseIp(String(address));
          if (name === null || ip === null) return 'none';
          const entry = auto.table.get(name);
          if (entry.ranges !== null && entry.ranges.hasParsed(ip)) return 'verified';
          if (entry.dns.length === 0 || classify(ip) !== 'public') return 'unknown';
          try { return await auto._verify(entry, ip); } catch (_) { return 'unknown'; }
        }
      }
    };
  }
};
