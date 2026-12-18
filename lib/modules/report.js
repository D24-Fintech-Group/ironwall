'use strict';

/**
 * Reporting: what is on, what is waiting, what was loosened, and how much is covered.
 *
 * Nothing here looks at a request. The module declares the catalogue of the core's own
 * checks so that they have names, prints one block when the firewall starts (every
 * protection and its state, the questions that wait for the team, what could not be
 * switched on, what configuration loosened, how the process is deployed, what the firewall
 * costs, the coverage score), counts decisions per rule, and after the first hour of traffic
 * says what that hour looked like.
 *
 *   ironwall({ reporting: { report: 'text' | 'json' | false, firstHour: true, firstHourAfter: '1h' } })
 *   ironwall({ reporting: 'json' })       // short for { report: 'json' }
 *
 * The block goes to the default log. A log function the application supplied receives it
 * only when `report` was set by hand: such a function is a sink for decisions, and a new
 * kind of entry in it must be asked for. Everybody can listen: wall.on('report', fn) and
 * wall.on('first-hour', fn).
 */

const cluster = require('node:cluster');
const { performance } = require('node:perf_hooks');
const { CATALOG } = require('../core/catalog');
const { RANK, normState } = require('../core/policy');
const cover = require('../core/coverage');
const { detectInstances, detectServerless, sourceSize, TARGETS } = require('../core/deployment');
const { parseDuration } = require('../util');

// Taken when the package starts loading: this file is among the first it reads.
const LOADED = { at: performance.now(), heap: process.memoryUsage().heapUsed, used: false };

const KEYS = new Set(['report', 'firstHour', 'firstHourAfter', 'clock']);
const MAX_RULES = 2000;
const MAX_LINES = 40;
const WIDTH = 110;
const LONG = 170; // one finding or question per line, however wide
const STATE_ORDER = ['block', 'guard', 'learn', 'waiting', 'off'];
const MB = 1048576;
const DETACHED = new WeakMap();

// Options that switch a whole built-in protection off when they are false.
const SWITCHES = [
  ['rateLimit', (c) => c.rateLimit === null], ['authLimit', (c) => c.authLimit === null], ['probeLimit', (c) => c.probeLimit === null],
  ['ban', (c) => c.ban === null], ['scanner', (c) => c.scanner === null], ['csrf', (c) => c.csrf === null],
  ['graphql', (c) => c.graphql === null], ['llm', (c) => c.llm === null], ['websocket', (c) => c.websocket === null],
  ['server', (c) => c.server === null], ['headers', (c) => c.headers === null], ['cookies', (c) => c.cookies === null],
  ['uploads', (c) => c.uploads.blockExtensions.size === 0 && c.uploads.strictMultipart !== true && c.uploads.scanContent !== true],
  ['leakGuard', (c) => c.leakGuard !== true], ['cacheDeception', (c) => c.cacheDeception !== true], ['protoCanary', (c) => c.protoCanary !== true],
  ['inspectHeaders', (c) => c.inspectHeaders !== true], ['jwt', (c) => c.jwt !== true]
];

function configure(options) {
  let o = options;
  if (o === undefined || o === null) o = {};
  else if (typeof o === 'string') o = { report: o };
  else if (typeof o !== 'object' || Array.isArray(o)) throw new TypeError('ironwall: reporting must be an object, "text", "json" or false');
  for (const k of Object.keys(o)) if (!KEYS.has(k)) throw new TypeError('ironwall: unknown option "reporting.' + k + '"');
  const report = o.report === undefined || o.report === true ? 'text' : o.report;
  if (report !== 'text' && report !== 'json' && report !== false) throw new TypeError('ironwall: reporting.report must be "text", "json" or false');
  if (o.firstHour !== undefined && typeof o.firstHour !== 'boolean') throw new TypeError('ironwall: reporting.firstHour must be true or false');
  if (o.clock !== undefined && typeof o.clock !== 'function') throw new TypeError('ironwall: reporting.clock must be a function returning milliseconds');
  const after = parseDuration(o.firstHourAfter, 3600000);
  if (!(after > 0)) throw new TypeError('ironwall: reporting.firstHourAfter must be a duration above zero');
  return { report, explicit: o.report !== undefined, firstHour: o.firstHour !== false, firstHourAfter: after, clock: o.clock || null };
}

function round(n, digits) {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

function clip(s, max) {
  const v = String(s).replace(/[\x00-\x1f\x7f]/g, ' ');
  return v.length > max ? v.slice(0, max - 2) + '..' : v;
}

/** "label  a, b, c" wrapped at the line width, continuation lines indented under the first item. */
function wrapped(label, items, maxLines) {
  const lines = [];
  let line = label;
  let shown = 0;
  for (let i = 0; i < items.length; i++) {
    const piece = items[i] + (i === items.length - 1 ? '' : ',');
    if (line.length + 1 + piece.length > WIDTH && line.length > label.length) {
      if (lines.length === maxLines - 1) { line += ' and ' + (items.length - shown) + ' more'; break; }
      lines.push(line);
      line = ' '.repeat(label.length);
    }
    line += ' ' + piece;
    shown++;
  }
  lines.push(line.replace(/,$/, ''));
  return lines;
}

/** The state a rule would be in had nobody configured anything. */
function defaultState(policy, key) {
  const k = String(key).toLowerCase();
  const bare = k.replace(/\.\*?$/, '');
  const d = policy.describe(k) || policy.describe(bare) || policy.describe(bare + '.x');
  return d === null ? 'block' : d.state;
}

/** The rule modes of a route as [key, state], families written "family.*". */
function routeModes(table) {
  const out = [];
  for (const [id, state] of table.exact) out.push([id, state]);
  for (const [prefix, state] of table.families) if (!table.exact.has(prefix.slice(0, -1))) out.push([prefix + '*', state]);
  return out;
}

/**
 * Everything that makes this firewall weaker than its defaults, with where it was said and
 * until when it holds. Configuration records neither a person nor an end date, so `by` is
 * the option and `until` is empty unless the loosening expires by itself.
 * @returns {Array<{what: string, from: string, to: string, by: string, until: string}>}
 */
function loosened(guard) {
  const cfg = guard.cfg;
  const policy = guard.policy;
  const out = [];
  const add = (what, from, to, by, until) => out.push({ what, from, to, by, until: until || '' });
  if (cfg.mode !== 'block') add('every protection', 'block', cfg.mode === 'off' ? 'off' : 'learn', 'mode: "' + cfg.mode + '"');
  if (policy.monitorUntil !== 0 && Date.now() < policy.monitorUntil) add('every protection', 'block', 'learn', 'monitor-only switch', new Date(policy.monitorUntil).toISOString());
  if (cfg.sensitivity === 'balanced') add('signature threshold', 'strict', 'balanced', 'sensitivity: "balanced"');
  if (cfg.failOpen === 'always') add('checks that fail on critical routes', 'refuse', 'let through', 'failOpen: "always"');
  if (cfg.skip !== null) add('paths named in skip', 'inspected', 'off', 'skip');
  if (cfg.allowlist.size !== 0) add('addresses on the allowlist', 'inspected', 'off', 'allowlist');
  if (cfg.rules.disable.length !== 0) add('signatures ' + clip(cfg.rules.disable.join(', '), 60), 'block', 'off', 'rules.disable');
  if (cfg.methodOverride === 'allow') add('method-override headers', 'stripped', 'honoured', 'methodOverride: "allow"');
  if (cfg.openRedirect === 'off') add('open-redirect check', 'on', 'off', 'openRedirect: "off"');
  for (const [name, off] of SWITCHES) if (off(cfg)) add(name, 'on', 'off', name + ': false');
  for (const key of Object.keys(cfg.ruleModes)) {
    const to = normState(cfg.ruleModes[key], 'rules.modes');
    const from = defaultState(policy, key);
    if (RANK[to] < RANK[from]) add('rule ' + key, from, to, 'rules.modes');
  }
  for (const [id, m] of policy.moved) {
    const from = defaultState(policy, id);
    if (RANK[m.state] < RANK[from] && policy.overrides.get(id) === undefined) add('rule ' + id, from, m.state, 'moved at run time' + (m.reason ? ': ' + clip(m.reason, 60) : ''));
  }
  cfg.routes.forEach((r, i) => {
    const name = 'route ' + clip(cover.routeLabel(r, i), 50);
    const by = 'routes[' + i + ']';
    if (r.skip === true) add(name, 'inspected', 'off', by + '.skip');
    else if (r.mode === 'off') add(name, 'inspected', 'off', by + '.mode');
    else if (r.mode === 'monitor' && cfg.mode === 'block') add(name, 'block', 'learn', by + '.mode');
    if (r.csrf === false && cfg.csrf !== null) add(name + ' csrf', 'on', 'off', by + '.csrf');
    if (r.rateLimit === false && cfg.rateLimit !== null) add(name + ' rate limit', 'on', 'off', by + '.rateLimit');
    if (r.skipRules !== null && r.skipRules !== undefined) add(name + ' signatures ' + clip(Array.from(r.skipRules).join(', '), 40), 'block', 'off', by + '.rules.disable');
    if (r.modes !== undefined) {
      for (const [key, to] of routeModes(r.modes)) {
        const from = defaultState(policy, key);
        if (RANK[to] < RANK[from]) add(name + ' rule ' + key, from, to, by + '.rules.modes');
      }
    }
  });
  return out;
}

function create(guard, settings) {
  // The core's own checks, named. A family another module has already declared stays theirs.
  const declared = new Set(guard.policy.list().map((d) => d.id));
  guard.policy.register(CATALOG.filter((e) => !declared.has(e.id)), 'core');

  const first = LOADED.used === false;
  LOADED.used = true;
  const heapNow = process.memoryUsage().heapUsed;
  // Exact only for the first firewall of a process that builds it right after loading the package.
  const measured = { heapUsedMB: round(heapNow / MB, 1), grownMB: first ? round(Math.max(0, heapNow - LOADED.heap) / MB, 1) : null, sinceLoadMs: first ? round(performance.now() - LOADED.at, 1) : null };

  const perRule = new Map(); // rule id -> { block, guard, monitor, last }
  const startedAt = Date.now();
  let firstAt = 0;
  let firstHourSent = false;
  let started = false;
  let delivered = false;

  const clock = (now) => (settings.clock !== null ? settings.clock() : (typeof now === 'number' ? now : Date.now()));

  function footprint() {
    const constructMs = typeof guard.constructMs === 'number' ? round(guard.constructMs, 1) : null;
    const startupMs = constructMs !== null ? constructMs : measured.sinceLoadMs;
    return {
      heapUsedMB: measured.heapUsedMB, grownMB: measured.grownMB, constructMs, sinceLoadMs: measured.sinceLoadMs, startupMs,
      exact: constructMs !== null, targets: { heapMB: TARGETS.heapMB, startupMs: TARGETS.startupMs },
      heapOk: measured.grownMB === null ? null : measured.grownMB <= TARGETS.heapMB,
      startupOk: startupMs === null ? null : startupMs <= TARGETS.startupMs
    };
  }

  function footprintFindings(report) {
    const f = footprint();
    if (f.grownMB === null) {
      report.add({ module: 'reporting', level: 'info', check: 'footprint.memory', detail: 'process heap ' + f.heapUsedMB + ' MB; the cost of the firewall is measured for the first one a process builds' });
    } else {
      report.add({
        module: 'reporting', level: 'info', check: 'footprint.memory',
        detail: 'heap grew by ' + f.grownMB + ' MB from loading the package to a built firewall (target ' + TARGETS.heapMB + ' MB)' +
          (f.heapOk ? '' : '; that includes what the application loaded in between, "ironwall report" measures the firewall alone')
      });
    }
    if (f.constructMs !== null) {
      report.add({ module: 'reporting', level: f.startupOk ? 'info' : 'warn', check: 'footprint.startup', detail: 'the firewall was built in ' + f.constructMs + ' ms (target ' + TARGETS.startupMs + ' ms)' });
    } else if (f.sinceLoadMs !== null) {
      report.add({
        module: 'reporting', level: 'info', check: 'footprint.startup',
        detail: f.sinceLoadMs + ' ms from loading the package to a built firewall (target ' + TARGETS.startupMs + ' ms)' +
          (f.startupOk ? '' : '; that includes what the application did in between, "ironwall report" measures the firewall alone')
      });
    }
  }

  /** What needs one line from the application before it can work: [{ id, protection, line, why }]. */
  function waitingNow() {
    const out = [];
    if (guard.raspActive !== true) {
      out.push({ id: 'runtime-guards', protection: 'runtime', line: 'runtime: true', why: 'the runtime guards (shell, file, outbound) are switched off, so what a request value does inside the application is not checked' });
    } else if (guard.dbProtected !== true) {
      out.push({ id: 'database-guard', protection: 'runtime', line: 'wall.protectDb(client)   // or wall.protectMongo(client)', why: 'the shell, file and outbound guards are installed; the database guard is the one that needs the client object' });
    }
    if (guard.cfg.identify === null) {
      out.push({ id: 'sign-in-hook', protection: '', line: 'identify: (req) => ({ user, tenant })', why: 'no sign-in hook: users are known only when a sign-in library sets req.user' });
    }
    return out;
  }

  /** The module's own startup findings: deployment, footprint, what is off, what waits for one line. */
  function start(report) {
    if (started) return;
    started = true;
    const cfg = guard.cfg;
    const inst = detectInstances(process.env, cluster);
    if (inst.several) {
      report.add({
        module: 'reporting', level: 'warn', check: 'instances',
        detail: 'this process looks like one of several (' + inst.hints.join(', ') + '). Rate limits, counters and bans are kept in memory per process: ' +
          'with N instances a client gets N times each limit and a ban holds on one instance only, until a shared store is added'
      });
    }
    const fn = detectServerless(process.env);
    if (fn.detected) {
      report.add({
        module: 'reporting', level: 'warn', check: 'serverless',
        detail: 'running on ' + fn.platform + ': memory does not survive between invocations, so rate limits, strike counts and bans do not add up. ' +
          'Everything decided from one request alone (attack payloads, protocol rules, size limits) still blocks; counters need a shared store or the edge'
      });
    }
    footprintFindings(report);
    const names = require('../core/list').map((d) => d.name);
    for (const name of names) {
      if (!guard.modules.instances.has(name)) report.add({ module: 'reporting', level: 'info', check: 'module-off', detail: 'module "' + name + '" is off (switched off in the options)' });
    }
    for (const l of loosened(guard)) report.add({ module: 'reporting', level: 'info', check: 'loosened', detail: l.what + ': ' + l.from + ' -> ' + l.to + ' (' + l.by + (l.until ? ', until ' + l.until : '') + ')' });
    if (cfg.llm !== null && !cover.llmRoutesKnown(cfg)) {
      report.decision({
        id: 'llm.routes', module: 'core', question: 'Which routes pass user text to a language model?',
        suggestion: 'llm: { routes: ["/api/chat"] }, or llm: false when there is none', evidence: 'no route is marked; the prompt-injection and output guards have nothing to watch'
      });
    }
    for (const w of waitingNow()) report.add({ module: 'reporting', level: 'info', check: 'waiting', detail: w.why + '; add ' + w.line });
  }

  function ensure() {
    const report = guard.startup();
    if (!started) start(report);
    return report;
  }

  /** The startup report as data. */
  function json() {
    const report = ensure();
    const cov = cover.coverage(guard, { report });
    const mine = (f) => f.module === 'reporting';
    const others = report.findings.filter((f) => !mine(f) && f.check.startsWith('loosened')).map((f) => ({ what: f.detail, from: '', to: '', by: 'module ' + f.module, until: '' }));
    const inst = detectInstances(process.env, cluster);
    const fn = detectServerless(process.env);
    const names = require('../core/list').map((d) => d.name);
    return {
      createdAt: new Date(report.createdAt).toISOString(),
      version: require('../../package.json').version,
      level: report.level,
      mode: guard.cfg.mode, sensitivity: guard.cfg.sensitivity, defaultTier: guard.cfg.defaultTier,
      protections: cover.summary(guard, report),
      modulesOff: names.filter((n) => !guard.modules.instances.has(n)),
      decisions: report.decisions.slice(),
      waiting: waitingNow(),
      problems: report.findings.filter((f) => f.level === 'warn' || f.level === 'fail'),
      loosened: loosened(guard).concat(others),
      deployment: { instances: inst, serverless: fn },
      footprint: footprint(),
      coverage: { score: cov.score, routes: cov.routes.length, withoutPolicy: cov.routes.filter((r) => r.source !== 'default' && !r.policy).length }
    };
  }

  /** The startup report as one block of at most MAX_LINES lines. */
  function text() {
    const j = json();
    const lines = ['[ironwall] startup report: ironwall ' + j.version + ', mode ' + j.mode + ', sensitivity ' + j.sensitivity + ', undeclared routes are ' + j.defaultTier];
    const byState = new Map(STATE_ORDER.map((s) => [s, []]));
    for (const p of j.protections) {
      const s = p.states;
      const kinds = [['block', s.block], ['guard', s.guard], ['learn', s.learn], ['waiting', s.wait], ['off', s.off]].filter((k) => k[1] !== 0);
      let note = String(p.rules);
      if (p.library) note = 'when called';
      else if (kinds.length > 1) note = kinds.map((k) => k[1] + ' ' + k[0]).join(', ');
      else if (p.signatures > 0) note = p.rules + ' families, ' + p.signatures + ' signatures';
      if (p.decisions > 0) note += '; ' + p.decisions + ' open decision' + (p.decisions === 1 ? '' : 's');
      byState.get(p.state).push(p.name + ' (' + note + ')');
    }
    let budget = 12;
    for (const state of STATE_ORDER) {
      const items = byState.get(state);
      if (items.length === 0 || budget <= 0) continue;
      const part = wrapped('  ' + state.padEnd(8), items, Math.min(4, budget));
      budget -= part.length;
      for (const l of part) lines.push(l);
    }
    if (j.modulesOff.length !== 0) lines.push(wrapped('  modules switched off:', j.modulesOff, 1)[0]);
    const section = (title, items, render) => {
      if (items.length === 0) return;
      lines.push('  ' + title + ' (' + items.length + '):');
      for (const it of items.slice(0, 5)) lines.push('    - ' + clip(render(it), LONG));
      if (items.length > 5) lines.push('    ... and ' + (items.length - 5) + ' more (wall.reporting.json())');
    };
    const asks = j.decisions.map((d) => d.id + ': ' + d.question + (d.suggestion ? ' -> ' + d.suggestion : '')).concat(j.waiting.map((w) => w.why + ' -> ' + w.line));
    section('waiting for you', asks, (a) => a);
    // The two deployment warnings get lines of their own below, where a long list cannot push them out.
    const problems = j.problems.filter((f) => !(f.module === 'reporting' && (f.check === 'instances' || f.check === 'serverless')));
    section('could not be switched on, or needs attention', problems, (f) => '[' + f.level + '] ' + f.module + ' ' + f.check + ': ' + f.detail);
    section('loosened', j.loosened, (l) => l.what + (l.from ? ': ' + l.from + ' -> ' + l.to : '') + ' (by ' + l.by + ', ' + (l.until ? 'until ' + l.until : 'no owner or end date recorded') + ')');
    if (j.loosened.length === 0) lines.push('  loosened: nothing, every default is in place');
    const d = j.deployment;
    if (d.instances.several) lines.push('  instances: several (' + clip(d.instances.hints.join(', '), 50) + '): limits and bans are per process, multiplied until a shared store is added');
    if (d.serverless.detected) lines.push('  serverless: ' + d.serverless.platform + ': counters do not survive between invocations; payload blocking still works');
    const f = j.footprint;
    const cost = [];
    if (f.grownMB !== null) cost.push('heap +' + f.grownMB + ' MB (target ' + f.targets.heapMB + ')');
    else cost.push('process heap ' + f.heapUsedMB + ' MB');
    if (f.startupMs !== null) cost.push((f.exact ? 'built in ' : 'load to built ') + f.startupMs + ' ms (target ' + f.targets.startupMs + ')');
    lines.push('  footprint: ' + cost.join(', '));
    lines.push('  coverage: ' + j.coverage.score + '/100 over ' + j.coverage.routes + ' route' + (j.coverage.routes === 1 ? '' : 's') +
      (j.coverage.withoutPolicy > 0 ? ', ' + j.coverage.withoutPolicy + ' without a policy' : '') + ' (table: ironwall coverage)');
    if (lines.length > MAX_LINES) {
      const tail = lines.slice(-2);
      lines.length = MAX_LINES - 3;
      lines.push('    ... shortened (wall.reporting.json() has everything)');
      lines.push(tail[0], tail[1]);
    }
    return lines.join('\n');
  }

  /** Send a block to the log the firewall was given. @returns {boolean} whether it went anywhere */
  function deliver(action, level, body, data) {
    const log = guard.cfg.log;
    if (settings.report === false || log === false) return false;
    if (log === 'default') {
      console.warn(settings.report === 'json' ? '[ironwall] ' + JSON.stringify(Object.assign({ action }, data)) : body);
      return true;
    }
    if (typeof log === 'function' && settings.explicit) {
      const entry = { action, time: new Date().toISOString(), level, report: data };
      if (settings.report === 'text') entry.text = body;
      try { log(entry); } catch (_) { /* logger failed */ }
      return true;
    }
    return false;
  }

  function onStartup() {
    if (delivered) return;
    delivered = true;
    try {
      if (firstAt === 0 && guard.counters.requests > 0) firstAt = clock();
      const data = json();
      const body = text();
      guard.emit('report', { level: data.level, text: body, report: data });
      deliver('startup', data.level, body, data);
    } catch (e) { guard._internalError(e, 'module:reporting'); }
  }
  guard.on('startup', onStartup);

  function top(action, n) {
    const list = [];
    for (const [rule, c] of perRule) if (c[action] !== 0) list.push({ rule, count: c[action] });
    list.sort((a, b) => b.count - a.count || (a.rule < b.rule ? -1 : 1));
    return list.slice(0, n);
  }

  /** What the traffic so far looked like: the report of the first hour, available at any time. */
  function firstHour(now) {
    const t = clock(now);
    const c = guard.counters;
    const report = ensure();
    return {
      time: new Date(t).toISOString(),
      since: firstAt === 0 ? null : new Date(firstAt).toISOString(),
      minutes: firstAt === 0 ? 0 : Math.round((t - firstAt) / 60000),
      requests: c.requests, blocked: c.blocked, guarded: c.guarded, learned: c.monitored, rateLimited: c.rateLimited, bannedHits: c.bannedHits, bans: c.bans,
      topBlocked: top('block', 5), topGuarded: top('guard', 5), topLearned: top('monitor', 5),
      decisions: report.decisions.map((d) => ({ id: d.id, module: d.module, question: d.question, suggestion: d.suggestion })),
      waiting: waitingNow().map((w) => ({ id: w.id, line: w.line, why: w.why }))
    };
  }

  function firstHourText(s) {
    const list = (items) => (items.length === 0 ? 'nothing' : items.map((i) => i.rule + ' x' + i.count).join(', '));
    const lines = ['[ironwall] first-hour report: ' + s.requests + ' requests in ' + s.minutes + ' minutes'];
    lines.push('  blocked  ' + s.blocked + ': ' + clip(list(s.topBlocked), WIDTH - 20));
    lines.push('  guarded  ' + s.guarded + ': ' + clip(list(s.topGuarded), WIDTH - 20));
    lines.push('  learned  ' + s.learned + ': ' + clip(list(s.topLearned), WIDTH - 20));
    if (s.bans !== 0 || s.bannedHits !== 0) lines.push('  bans     ' + s.bans + ' (' + s.bannedHits + ' requests from banned or blocklisted addresses)');
    const asks = s.decisions.map((d) => d.id + ': ' + d.question + (d.suggestion ? ' -> ' + d.suggestion : '')).concat(s.waiting.map((w) => w.why + ' -> ' + w.line));
    if (asks.length === 0) lines.push('  waiting for you: nothing');
    else {
      lines.push('  waiting for you (' + asks.length + '):');
      for (const a of asks.slice(0, 8)) lines.push('    - ' + clip(a, LONG));
      if (asks.length > 8) lines.push('    ... and ' + (asks.length - 8) + ' more (wall.report().decisions)');
    }
    return lines.join('\n');
  }

  function counters() {
    const requests = guard.counters.requests;
    const rules = [];
    for (const [rule, c] of perRule) {
      const total = c.block + c.guard + c.monitor;
      rules.push({ rule, block: c.block, guard: c.guard, monitor: c.monitor, total, blockRate: requests === 0 ? 0 : c.block / requests, lastSeen: new Date(c.last).toISOString() });
    }
    rules.sort((a, b) => b.total - a.total || (a.rule < b.rule ? -1 : 1));
    return {
      since: new Date(startedAt).toISOString(), requests,
      blocked: guard.counters.blocked, guarded: guard.counters.guarded, monitored: guard.counters.monitored,
      rateLimited: guard.counters.rateLimited, bannedHits: guard.counters.bannedHits, rules
    };
  }

  const api = {
    /** The coverage score and the table per route. opts.discovery: { routes: ['GET /x', ...] } */
    coverage: (opts) => cover.coverage(guard, Object.assign({ report: ensure() }, opts)),
    /** The coverage table as text. */
    table: (opts) => cover.table(api.coverage(opts)),
    /** Decisions per rule and action since the firewall was built. */
    counters,
    /** The startup report as text and as data. */
    text,
    json,
    /** Heap and startup time against the footprint targets. size: true also reads the package's size from disk. */
    footprint: (opts) => (opts && opts.size === true ? Object.assign(footprint(), sourceSize(), { sourceTargetKB: TARGETS.sourceKB }) : footprint()),
    /** What the traffic so far looked like (sent by itself one hour after the first request). */
    firstHour: () => firstHour(),
    /** What a build gate compares the next build with, and the comparison. */
    baseline: (previous, opts) => cover.baseline(api.coverage(opts), ensure(), previous || null, clock()),
    gate: (base, opts) => cover.gate(api.coverage(opts), ensure(), base || null, Object.assign({ now: clock() }, opts))
  };

  return {
    start,
    event(event) {
      if (firstAt === 0) firstAt = clock();
      const id = typeof event.reason === 'string' ? event.reason : 'unknown';
      let c = perRule.get(id);
      if (c === undefined) {
        // Rule ids are a fixed set; the cap is for a caller that reports reasons of its own making.
        const key = perRule.size >= MAX_RULES ? '(other)' : id;
        c = perRule.get(key);
        if (c === undefined) { c = { block: 0, guard: 0, monitor: 0, last: 0 }; perRule.set(key, c); }
      }
      if (event.action === 'block') c.block++; else if (event.action === 'guard') c.guard++; else c.monitor++;
      c.last = Date.now();
    },
    // Rides on the guard's own 30-second sweep (an unref'd timer): no timer of its own, nothing on the request path.
    sweep(now) {
      const t = clock(now);
      if (firstAt === 0) { if (guard.counters.requests > 0) firstAt = t; return; }
      if (firstHourSent || !settings.firstHour || t - firstAt < settings.firstHourAfter) return;
      firstHourSent = true;
      const summary = firstHour(t);
      guard.emit('first-hour', summary);
      deliver('first-hour', 'info', firstHourText(summary), summary);
    },
    api
  };
}

/**
 * The reporting API of a firewall, whether or not the module is in the module list: the
 * commands of the executable use it on a firewall they build themselves.
 */
function reporterFor(guard) {
  const inst = guard.modules.instances.get('reporting');
  if (inst !== undefined && inst.api !== undefined) return inst.api;
  let own = DETACHED.get(guard);
  if (own === undefined) { own = create(guard, configure({ report: false })); DETACHED.set(guard, own); }
  return own.api;
}

module.exports = { name: 'reporting', rules: [], configure, create, reporterFor, loosened };
