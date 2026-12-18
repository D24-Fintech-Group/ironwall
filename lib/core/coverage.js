'use strict';

/**
 * Coverage: which protection is doing what on which route, and one number for all of it.
 *
 * Rows are routes. They come from the `routes` option (declared), from what the learning
 * module has seen (learned), from an inventory handed in (discovered), and one last row "*"
 * stands for every route nobody named. Columns are protections: the groups of the core
 * catalogue (lib/core/catalog.js) and one per protection module.
 *
 * A cell is the state of one protection on one route, worked out from the rules of the
 * protection that apply to the route:
 *
 *   block    at least one of its rules refuses requests there
 *   guard    none blocks, at least one makes the client pass a check
 *   waiting  none enforces, and the protection has an open decision or waits for the
 *            application to install it
 *   learn    none enforces, at least one records
 *   off      every rule is off (switched off, the route is skipped, mode is "off")
 *   (none)   the protection does not apply to the route (GraphQL limits on a route that is
 *            not GraphQL); such a cell is left out of the score
 *
 * The score:
 *
 *   score = round(100 * sum(weight(tier of the route) for every cell that is block or guard)
 *                     / sum(weight(tier of the route) for every cell that applies))
 *
 *   weight: public 1, authenticated 2, sensitive 3, critical 4
 *
 * So the score is the share of route x protection cells that enforce, where a cell on a
 * critical route counts four times as much as one on a public route. Routes are ordered as
 * declared, then by name, and protections in catalogue order, then by name: the same
 * configuration and the same inventory always give the same table and the same number.
 */

const { PROTECTIONS, lookup, protectionOf, switchedOn } = require('./catalog');
const { TIERS, RANK } = require('./policy');
const { trimEnd } = require('../util');

const WEIGHT = { public: 1, authenticated: 2, sensitive: 3, critical: 4 };
const MAX_INVENTORY = 500;
const LETTER = { block: 'B', guard: 'G', learn: 'L', waiting: 'W', off: 'o' };
const SAMPLE = { ':n': '1', ':uuid': '00000000-0000-4000-8000-000000000000', ':hex': '0123456789abcdef', ':id': 'a1b2c3d4e5f6a7b8c9d0e1f2' };
const BODYLESS = new Set(['GET', 'HEAD', 'OPTIONS']);

function patternText(p, index) {
  if (typeof p === 'string') return p;
  if (p instanceof RegExp) return String(p);
  if (Array.isArray(p)) return p.map((x) => patternText(x, index)).join(' | ');
  if (typeof p === 'function') return '(function ' + (p.name || '#' + index) + ')';
  return String(p);
}

/** The name a `routes` entry goes by in a table: "POST,PUT /v1/orders". */
function routeLabel(r, index) {
  const methods = r.methods === undefined ? '' : Array.from(r.methods).sort().join(',');
  return (methods === '' ? '' : methods + ' ') + patternText(r.pattern, index);
}

/** A path that a string pattern matches, or null when the pattern is not a plain path. */
function literalPath(p) {
  if (Array.isArray(p)) { for (const x of p) { const s = literalPath(x); if (s !== null) return s; } return null; }
  if (typeof p !== 'string' || p.length === 0) return null;
  return p.endsWith('*') ? p.slice(0, -1) || '/' : p;
}

/** "/users/:n/orders/:uuid" with the placeholders of routeKey() filled in, so that a matcher can be asked. */
function samplePath(path) {
  if (path.indexOf(':') === -1) return path;
  return path.split('/').map((seg) => SAMPLE[seg] || seg).join('/');
}

/** One inventory item as { method, path, tier, hits }, or null when it is not a route. */
function inventoryItem(item) {
  let method = '';
  let path = '';
  let tier;
  let hits = 0;
  if (typeof item === 'string') path = item;
  else if (item !== null && typeof item === 'object') {
    path = typeof item.path === 'string' ? item.path : String(item.key || item.route || '');
    if (typeof item.method === 'string') method = item.method;
    tier = item.tier;
    if (typeof item.hits === 'number' && item.hits > 0) hits = item.hits;
  }
  const m = /^([A-Za-z]{1,12}) {1,4}(\/.{0,2000})$/.exec(path.trim());
  if (m !== null) { if (method === '') method = m[1]; path = m[2]; }
  path = path.trim();
  if (path.charCodeAt(0) !== 47) return null;
  return { method: method.toUpperCase(), path, tier: TIERS.includes(tier) ? tier : undefined, hits };
}

/** The `routes` entry a request for this method and path would get, as the guard picks it. */
function declaredFor(cfg, method, path) {
  const p = samplePath(path);
  const pl = p.toLowerCase();
  const verb = method === 'WS' ? 'GET' : method;
  for (const r of cfg.routes) {
    if (r.methods !== undefined && verb !== '' && !r.methods.has(verb)) continue;
    let hit = false;
    try { hit = r.match(p, pl) === true; } catch (_) { hit = false; }
    if (hit) return r;
  }
  return null;
}

function asked(matcher, path) {
  if (typeof matcher !== 'function' || path === null) return false;
  try { return matcher(path, path.toLowerCase()) === true; } catch (_) { return false; }
}

/** What the learning module has seen, [] when it is absent. */
function learnedRoutes(guard) {
  const inst = guard.modules.instances.get('learn');
  if (inst === undefined || inst === null || inst.api === undefined || typeof inst.api.routes !== 'function') return [];
  try {
    const list = inst.api.routes();
    return Array.isArray(list) ? list : [];
  } catch (e) { guard._internalError(e, 'coverage:learn'); return []; }
}

/** The rows of the table, without their cells. */
function rows(guard, discovery) {
  const cfg = guard.cfg;
  const out = [];
  const byRoute = new Map();
  cfg.routes.forEach((r, i) => {
    const row = {
      key: routeLabel(r, i), tier: r.tier || cfg.defaultTier, source: 'declared', policy: true,
      hits: 0, seen: 0, route: r, path: literalPath(r.pattern), method: r.methods !== undefined && r.methods.size === 1 ? Array.from(r.methods)[0] : ''
    };
    byRoute.set(r, row);
    out.push(row);
  });
  const extra = new Map();
  let dropped = 0;
  const take = (list, source) => {
    for (const raw of list) {
      const item = inventoryItem(raw);
      if (item === null) continue;
      const r = declaredFor(cfg, item.method, item.path);
      if (r !== null) { const row = byRoute.get(r); row.hits += item.hits; row.seen++; continue; }
      const key = (item.method === '' ? '' : item.method + ' ') + item.path;
      const had = extra.get(key);
      if (had !== undefined) { had.hits += item.hits; continue; }
      if (extra.size >= MAX_INVENTORY) { dropped++; continue; }
      extra.set(key, { key, tier: item.tier || cfg.defaultTier, source, policy: false, hits: item.hits, seen: 1, route: null, path: samplePath(item.path), method: item.method });
    }
  };
  take(learnedRoutes(guard), 'learned');
  if (discovery !== undefined && discovery !== null) take(Array.isArray(discovery) ? discovery : (Array.isArray(discovery.routes) ? discovery.routes : []), 'discovered');
  for (const key of Array.from(extra.keys()).sort()) out.push(extra.get(key));
  out.push({ key: '*', tier: cfg.defaultTier, source: 'default', policy: false, hits: 0, seen: 0, route: null, path: null, method: '' });
  for (const row of out) {
    const mode = row.route !== null && row.route.mode !== undefined ? row.route.mode : cfg.mode;
    row.mode = mode;
    row.off = mode === 'off' || (row.route !== null && row.route.skip === true) || (cfg.skip !== null && asked(cfg.skip, row.path));
  }
  return { rows: out, dropped };
}

/**
 * The protections and their rules: [{ name, title, module, rules: [{ id, probe, entry }] }].
 * A rule of the core belongs to the protection its catalogue entry names, a rule of a
 * module to the module.
 */
function protections(guard) {
  const groups = new Map();
  for (const p of PROTECTIONS) groups.set(p.name, { name: p.name, title: p.title, module: 'core', rules: [], signatures: 0 });
  const modules = [];
  for (const d of guard.policy.list()) {
    const entry = d.module === 'core' ? lookup(d.id) : null;
    const name = d.module === 'core' ? (protectionOf(d.id) || d.category || 'core') : d.module;
    let g = groups.get(name);
    if (g === undefined) {
      g = { name, title: '', module: d.module, rules: [], signatures: 0 };
      groups.set(name, g);
      modules.push(name);
    }
    g.rules.push({ id: d.id, probe: d.id.endsWith('.*') ? d.id.slice(0, -1) + 'x' : d.id, entry, title: d.title });
  }
  const loaded = new Map();
  for (const r of guard.engine.rules) {
    const dot = r.id.indexOf('.');
    const fam = dot === -1 ? r.id : r.id.slice(0, dot);
    loaded.set(fam, (loaded.get(fam) || 0) + 1);
  }
  const out = [];
  const known = new Set(PROTECTIONS.map((p) => p.name));
  for (const g of groups.values()) {
    if (g.rules.length === 0) continue;
    for (const rule of g.rules) {
      rule.signatures = rule.entry !== null && rule.entry.engine === true ? (loaded.get(rule.id.slice(0, -2)) || 0) : -1;
      if (rule.signatures > 0) g.signatures += rule.signatures;
    }
    g.rules.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    if (known.has(g.name)) out.push(g);
  }
  for (const name of modules.filter((n) => !known.has(n)).sort()) out.push(groups.get(name));
  return out;
}

/** Whether a rule has anything to say on a route. */
function applies(guard, rule, row) {
  const scope = rule.entry === null ? undefined : rule.entry.scope;
  if (scope === undefined || scope === 'call') return true;
  if (scope === 'library') return false;
  const cfg = guard.cfg;
  const any = row.source === 'default';
  if (scope === 'auth') return cfg.authLimit !== null && (any || (!BODYLESS.has(row.method) && asked(cfg.authLimit.match, row.path)));
  if (scope === 'graphql') return cfg.graphql !== null && (any || asked(cfg.graphql.match, row.path) || (row.route !== null && !!row.route.graphql));
  if (scope === 'llm') {
    if (cfg.llm === null) return false;
    if (row.route !== null && row.route.llm !== undefined) return row.route.llm !== false;
    return any || asked(cfg.llm.match, row.path);
  }
  if (scope === 'ws') return cfg.websocket !== null && (any || row.method === 'WS');
  return true;
}

function llmRoutesKnown(cfg) {
  return cfg.llm !== null && (cfg.llm.match !== null || cfg.routes.some((r) => r.llm !== undefined && r.llm !== false));
}

/** The state one rule is in on one route: 'block' | 'guard' | 'learn' | 'off' | 'wait'. */
function ruleState(guard, rule, row) {
  if (row.off) return 'off';
  const entry = rule.entry;
  const route = row.route;
  if (entry !== null) {
    if (!switchedOn(entry, guard.cfg) || rule.signatures === 0) return 'off';
    // A runtime guard decides nothing until the application has installed it, and the model
    // guard nothing until somebody has said which routes feed a model.
    if (entry.scope === 'call' && guard.raspActive !== true) return 'wait';
    if (entry.scope === 'llm' && !llmRoutesKnown(guard.cfg)) return 'wait';
    if (route !== null) {
      if (entry.id === 'csrf.*' && route.csrf === false) return 'off';
      if (entry.id === 'rate.*' && route.rateLimit === false) return 'off';
    }
  }
  if (route !== null && route.skipRules !== null && route.skipRules !== undefined && (route.skipRules.has(rule.id) || route.skipRules.has(rule.id.replace(/\.\*$/, '')))) return 'off';
  let state = guard.policy.stateFor(rule.probe, row);
  if (state !== 'off' && row.mode !== 'block' && RANK[state] > RANK.learn) state = 'learn';
  return state;
}

/** The protections that have an open decision: name -> how many. */
function openDecisions(report, groups) {
  const open = new Map();
  if (report === null || report === undefined) return open;
  const names = new Set(groups.map((g) => g.name));
  for (const d of report.decisions) {
    const dot = d.id.indexOf('.');
    const fam = dot === -1 ? d.id : d.id.slice(0, dot);
    const name = names.has(d.module) ? d.module : (names.has(fam) ? fam : '');
    if (name !== '') open.set(name, (open.get(name) || 0) + 1);
  }
  return open;
}

function cellState(c, open) {
  if (c.block !== 0) return 'block';
  if (c.guard !== 0) return 'guard';
  if (c.wait !== 0) return 'waiting';
  if (c.learn !== 0) return open > 0 ? 'waiting' : 'learn';
  return 'off';
}

function cell(guard, group, row, open, everywhere) {
  const c = { state: '', block: 0, guard: 0, learn: 0, off: 0, wait: 0 };
  let n = 0;
  for (const rule of group.rules) {
    if (!everywhere && !applies(guard, rule, row)) continue;
    n++;
    c[ruleState(guard, rule, row)]++;
  }
  if (n === 0) return null;
  c.state = cellState(c, row.off ? 0 : open);
  return c;
}

/**
 * The score over rows that carry cells. `only` limits it to the named protections, which
 * is how a build gate compares with a baseline written before a protection existed.
 * @param {Array<{tier: string, cells: object}>} routes
 * @param {Set<string>} [only]
 * @returns {number} 0-100
 */
function score(routes, only) {
  let got = 0;
  let of = 0;
  for (const row of routes) {
    const w = WEIGHT[row.tier] || WEIGHT.sensitive;
    for (const name of Object.keys(row.cells)) {
      if (only !== undefined && only !== null && !only.has(name)) continue;
      of += w;
      const s = row.cells[name].state;
      if (s === 'block' || s === 'guard') got += w;
    }
  }
  return of === 0 ? 0 : Math.round(100 * got / of);
}

/**
 * The coverage table and score of a firewall.
 * @param {object} guard
 * @param {{discovery?: object|Array, report?: object}} [opts] discovery: { routes: ['GET /x', { method, path, tier }] };
 *   report: the startup report whose open decisions count (default: the guard's own)
 * @returns {{score: number, weights: object, protections: Array, routes: Array, decisions: number, dropped: number}}
 */
function coverage(guard, opts) {
  const o = opts || {};
  const report = o.report !== undefined ? o.report : guard.startup();
  const groups = protections(guard);
  const open = openDecisions(report, groups);
  const built = rows(guard, o.discovery);
  const used = new Set();
  const routes = built.rows.map((row) => {
    const cells = {};
    let got = 0;
    let of = 0;
    for (const g of groups) {
      const c = cell(guard, g, row, open.get(g.name) || 0, false);
      if (c === null) continue;
      cells[g.name] = c;
      used.add(g.name);
      of++;
      if (c.state === 'block' || c.state === 'guard') got++;
    }
    return {
      key: row.key, tier: row.tier, source: row.source, policy: row.policy, mode: row.mode, skipped: row.off, hits: row.hits, seen: row.seen,
      score: of === 0 ? 0 : Math.round(100 * got / of), cells
    };
  });
  return {
    score: score(routes),
    weights: Object.assign({}, WEIGHT),
    protections: groups.filter((g) => used.has(g.name)).map((g) => ({ name: g.name, title: g.title, module: g.module, rules: g.rules.length, signatures: g.signatures, decisions: open.get(g.name) || 0 })),
    routes,
    decisions: report === null || report === undefined ? 0 : report.decisions.length,
    dropped: built.dropped
  };
}

/**
 * Every protection with the state of its rules when no route says otherwise: the list a
 * startup report prints. Rules count wherever they apply.
 * @returns {Array<{name, title, module, state, rules, signatures, decisions, states: {block, guard, learn, off, wait}, offRules: string[]}>}
 */
function summary(guard, report) {
  const groups = protections(guard);
  const open = openDecisions(report === undefined ? guard.startup() : report, groups);
  const row = { key: '*', tier: guard.cfg.defaultTier, source: 'default', policy: false, route: null, path: null, method: '', mode: guard.cfg.mode, off: guard.cfg.mode === 'off' };
  return groups.map((g) => {
    const c = cell(guard, g, row, open.get(g.name) || 0, true);
    const offRules = [];
    if (!row.off) for (const rule of g.rules) if (ruleState(guard, rule, row) === 'off') offRules.push(rule.id);
    // A helper the application calls is there whenever it is called.
    const library = g.rules.every((r) => r.entry !== null && r.entry.scope === 'library');
    return {
      name: g.name, title: g.title, module: g.module, state: c.state, library, rules: g.rules.length, signatures: g.signatures, decisions: open.get(g.name) || 0,
      states: { block: c.block, guard: c.guard, learn: c.learn, off: c.off, wait: c.wait }, offRules
    };
  });
}

function pad(s, n) { return s.length >= n ? s : s + ' '.repeat(n - s.length); }

/** The table as text: one line per route, one column per protection. */
function table(cov) {
  const names = cov.protections.map((p) => p.name);
  const width = Math.min(44, Math.max(24, ...cov.routes.map((r) => r.key.length + (r.source === 'default' ? 20 : 0))));
  const lines = [];
  lines.push('coverage ' + cov.score + '/100  (' + cov.routes.length + ' route' + (cov.routes.length === 1 ? '' : 's') + ', ' + names.length + ' protections)');
  lines.push('');
  lines.push('  ' + pad('route', width) + '  ' + pad('tier', 13) + '  %  ' + names.map((_, i) => String(i + 1).padStart(3)).join(''));
  for (const r of cov.routes) {
    let label = r.source === 'default' ? '* (every other route)' : r.key;
    if (label.length > width) label = label.slice(0, width - 2) + '..';
    const marks = names.map((n) => (r.cells[n] === undefined ? '-' : LETTER[r.cells[n].state]).padStart(3)).join('');
    lines.push('  ' + pad(label, width) + '  ' + pad(r.tier, 13) + String(r.score).padStart(3) + '  ' + marks + (r.policy || r.source === 'default' ? '' : '   no policy'));
  }
  if (cov.dropped > 0) lines.push('  ... and ' + cov.dropped + ' more routes that are not shown');
  lines.push('');
  let line = ' ';
  names.forEach((n, i) => {
    const item = ' ' + String(i + 1).padStart(2) + ' ' + n;
    if (line.length + item.length > 100) { lines.push(line); line = ' '; }
    line += item + ' ';
  });
  if (line.trim().length !== 0) lines.push(trimEnd(line, ' '));
  lines.push('  B block  G guard  L learn  W waiting for a decision  o off  - does not apply');
  lines.push('  score: share of cells that block or guard, weighted by tier (public 1, authenticated 2, sensitive 3, critical 4)');
  return lines.join('\n');
}

/**
 * What a build gate compares the next build with.
 * @param {object} cov a coverage() result
 * @param {object} report the startup report
 * @param {object|null} previous the baseline being replaced: the date a decision was first seen is kept
 * @param {number} now epoch milliseconds
 */
function baseline(cov, report, previous, now) {
  const routes = {};
  for (const r of cov.routes) {
    routes[r.key] = { tier: r.tier, source: r.source, policy: r.policy, score: r.score, enforcing: Object.keys(r.cells).filter((n) => r.cells[n].state === 'block' || r.cells[n].state === 'guard') };
  }
  const decisions = {};
  const had = previous !== null && previous !== undefined && previous.decisions !== null && typeof previous.decisions === 'object' ? previous.decisions : {};
  for (const d of report.decisions) decisions[d.id] = typeof had[d.id] === 'string' ? had[d.id] : new Date(now).toISOString();
  return { version: 1, writtenAt: new Date(now).toISOString(), score: cov.score, protections: cov.protections.map((p) => p.name), routes, decisions };
}

/**
 * The build gate: what in this build is worse than the baseline or below the minimum.
 * @param {object} cov a coverage() result
 * @param {object} report the startup report
 * @param {object|null} base a baseline() result read back from its file, or null
 * @param {{min?: number, maxDecisionAgeDays?: number, now?: number}} [opts]
 * @returns {{ok: boolean, score: number, failures: Array<{check: string, detail: string}>, notes: string[]}}
 */
function gate(cov, report, base, opts) {
  const o = opts || {};
  const now = typeof o.now === 'number' ? o.now : Date.now();
  const maxAge = typeof o.maxDecisionAgeDays === 'number' ? o.maxDecisionAgeDays : 30;
  const failures = [];
  const notes = [];
  if (typeof o.min === 'number' && cov.score < o.min) failures.push({ check: 'minimum', detail: 'coverage is ' + cov.score + ', the minimum is ' + o.min });
  const current = new Map(cov.routes.map((r) => [r.key, r]));
  const known = base !== null && base !== undefined && base.routes !== null && typeof base.routes === 'object' ? base.routes : null;
  if (known === null) {
    notes.push('no baseline: a drop in coverage and the age of open decisions are not checked (write one with --write-baseline)');
  } else {
    // Protections the baseline never saw (a newer package adds them in learn) must not count as a drop.
    const then = Array.isArray(base.protections) ? new Set(base.protections) : null;
    const comparable = score(cov.routes, then);
    if (typeof base.score === 'number' && comparable < base.score) failures.push({ check: 'coverage', detail: 'coverage dropped from ' + base.score + ' to ' + comparable });
    for (const key of Object.keys(known).sort()) {
      const was = known[key];
      const is = current.get(key);
      if (was.source !== 'default' && was.policy === true && (is === undefined || is.policy !== true)) {
        failures.push({ check: 'route-policy', detail: 'route ' + key + ' had a policy in the baseline and has none now' });
        continue;
      }
      if (is === undefined || !Array.isArray(was.enforcing)) continue;
      const lost = was.enforcing.filter((n) => is.cells[n] === undefined || (is.cells[n].state !== 'block' && is.cells[n].state !== 'guard'));
      if (lost.length !== 0) failures.push({ check: 'coverage', detail: 'route ' + key + ' no longer enforces: ' + lost.join(', ') });
    }
    const since = base.decisions !== null && typeof base.decisions === 'object' ? base.decisions : {};
    for (const d of report.decisions) {
      const t = Date.parse(since[d.id]);
      if (Number.isNaN(t)) continue;
      const days = Math.floor((now - t) / 86400000);
      if (days > maxAge) failures.push({ check: 'decision-age', detail: 'decision ' + d.id + ' has been open for ' + days + ' days (limit ' + maxAge + '): ' + d.question });
    }
  }
  for (const r of cov.routes) {
    if (r.source === 'default' || r.policy === true) continue;
    if (known !== null && known[r.key] !== undefined) continue;
    failures.push({ check: 'route-policy', detail: 'new route ' + r.key + ' has no policy (name it in routes with a tier)' });
  }
  return { ok: failures.length === 0, score: cov.score, failures, notes };
}

module.exports = { coverage, summary, score, table, baseline, gate, protections, routeLabel, llmRoutesKnown, WEIGHT };
