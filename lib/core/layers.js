'use strict';

/**
 * Layered configuration: package defaults -> organisation policy -> project -> route.
 *
 * A lower layer may tighten whatever it likes. Loosening is defined per kind of option:
 *
 *   on        a protection that is on or off                  off is looser
 *   off       a switch that weakens when it is on             on is looser
 *   max       a ceiling (a limit, a threshold, a size)        higher is looser
 *   min       a floor (a counting window, a half-life)        lower is looser
 *   order     named values from loosest to tightest           earlier is looser
 *   state     a rule's state, off < learn < guard < block     lower is looser
 *   tier      a route's tier, public < ... < critical         lower is looser
 *   grant     a list that lets things through                 an added entry is looser
 *   restrict  a list that limits to its entries; empty = all  an added entry, or emptying it, is looser
 *   deny      a list of what is refused                       a removed entry is looser
 *   named     a list of named allowances                      an added name is looser
 *   proxy     trustProxy: false < 'auto' < ranges < true      wider is looser
 *   present   a secret or object that protects by being set  unsetting it is looser
 *
 * Without an organisation policy a project may loosen the defaults; every such change is
 * collected so that the startup report can print it and an alert can be raised. With one, a
 * value the policy names (or lists under `locked`) can be loosened only by an exception
 * { path, reason, owner, expires } that has not expired. A locked path takes an exception
 * from the policy file itself: a project cannot approve its own.
 */

const fs = require('node:fs');
const nodePath = require('node:path');
const { parseDuration, parseBytes } = require('../util');
const { RANK, TIERS, normState } = require('./policy');
const { DEFAULTS, merge, isPlain, preset } = require('./presets');

const ON = ['on'];
const OFF = ['off'];
const SECTION = ['section'];
const MAX = ['max', 'n'];
const MAX0 = ['max', 'n', true]; // 0, null and false mean "no limit"
const order = (...values) => ['order', values];

/** Option path -> kind. `*` stands for one segment. Options that are absent here are not security settings. */
const SCHEMA = {
  mode: order('off', 'monitor', 'block'),
  sensitivity: order('balanced', 'strict', 'paranoid'),
  trustProxy: ['proxy'],
  requireProxy: ON,
  originSecret: ['present'],
  allowedHosts: ['restrict'],
  allowlist: ['grant'],
  blocklist: ['deny'],
  limits: SECTION,
  'limits.*': MAX,
  'limits.body': ['max', 'b'], 'limits.upload': ['max', 'b'], 'limits.field': ['max', 'b'], 'limits.bodyTimeout': ['max', 'd'],
  'limits.inspectMs': ['neutral', 'n'],
  methods: ['grant'],
  allowGetBody: OFF,
  methodOverride: order('allow', 'strip', 'block'),
  charsets: ['grant'],
  contentEncodings: ['grant'],
  inspectHeaders: ON,
  emptyUserAgent: order('allow', 'block'),
  jwt: ON,
  'rules.disable': ['grant'],
  'rules.modes.*': ['state'],
  defaultTier: ['tier'],
  'score.thresholds.*.*': MAX,
  underAttack: ON,
  strict: ON,
  rateLimit: SECTION, 'rateLimit.max': MAX, 'rateLimit.window': ['min', 'd'],
  authLimit: SECTION, 'authLimit.max': MAX, 'authLimit.attempts': MAX0, 'authLimit.accountMax': MAX0, 'authLimit.window': ['min', 'd'],
  'authLimit.failureStatuses': ['deny'], 'authLimit.accountFields': ['deny'],
  probeLimit: SECTION, 'probeLimit.notFound': MAX, 'probeLimit.denied': MAX, 'probeLimit.window': ['min', 'd'], 'probeLimit.strikes': ['min', 'n'],
  ban: SECTION, 'ban.strikeLimit': MAX, 'ban.halfLife': ['min', 'd'], 'ban.banPrivate': ON, 'ban.maxTracked': ['neutral', 'n'],
  privateAddresses: order('exempt', 'limit'),
  scanner: SECTION, 'scanner.paths': ON, 'scanner.userAgents': ON, 'scanner.allowPaths': ['grant'],
  aiCrawlers: SECTION, 'aiCrawlers.mode': order('allow', 'limit', 'block'), 'aiCrawlers.max': MAX, 'aiCrawlers.window': ['min', 'd'], 'aiCrawlers.allow': ['grant'],
  csrf: SECTION, 'csrf.mode': ['rank', { off: 0, auto: 1, strict: 2, token: 2 }], 'csrf.trustedOrigins': ['grant'], 'csrf.exclude': ['grant'], 'csrf.referer': ON,
  headers: SECTION, 'headers.*': ON,
  cookies: SECTION, 'cookies.secure': ON, 'cookies.sameSite': order('none', 'lax', 'strict'), 'cookies.httpOnly': order(false, 'session', true),
  leakGuard: ON,
  cacheDeception: ON,
  openRedirect: order('off', 'evasive', 'strict'),
  allowedRedirectHosts: ['grant'],
  protoCanary: ON,
  graphql: SECTION, 'graphql.maxDepth': MAX, 'graphql.maxAliases': MAX, 'graphql.maxFields': MAX, 'graphql.maxDirectives': MAX, 'graphql.maxBatch': MAX,
  'graphql.maxCost': MAX, 'graphql.maxTokens': MAX, 'graphql.maxVariableDepth': MAX, 'graphql.defaultListSize': ['neutral', 'n'], 'graphql.maxVariableBytes': ['max', 'b'],
  'graphql.introspection': order(true, 'auto', false), 'graphql.persistedOnly': ON, 'graphql.paths': ['deny'],
  llm: SECTION, 'llm.threshold': MAX, 'llm.action': order('monitor', 'block'), 'llm.scanQuery': ON, 'llm.scanWebsocket': ON, 'llm.scanHeaders': ON,
  'llm.aggregate': ON, 'llm.sanitize': ON, 'llm.output': ON, 'llm.conversation': ON, 'llm.maxStrings': ['min', 'n'], 'llm.maxScanBytes': ['min', 'b'],
  'llm.maxInputTokens': MAX0,
  uploads: SECTION, 'uploads.blockExtensions': ['deny'], 'uploads.strictMultipart': ON, 'uploads.allowCompressed': OFF,
  'uploads.scanContent': ON, 'uploads.scanBytes': ['min', 'b'], 'uploads.maxScannedFiles': ['min', 'n'],
  'uploads.maxArchiveEntries': MAX, 'uploads.archiveBombRatio': MAX,
  websocket: SECTION, 'websocket.origins': ['restrict'], 'websocket.requireOrigin': ON, 'websocket.maxMessageBytes': ['max', 'b'], 'websocket.messages': MAX,
  'websocket.window': ['min', 'd'], 'websocket.maxConnectionsPerIp': MAX, 'websocket.inspect': ON,
  server: SECTION, 'server.headersTimeout': ['max', 'd', true], 'server.requestTimeout': ['max', 'd', true], 'server.keepAliveTimeout': ['max', 'd', true],
  'server.maxRequestsPerSocket': MAX0, 'server.maxConnectionsPerIp': MAX0, 'server.http2ResetBudget': MAX0, 'server.http2ResetWindow': ['min', 'd'],
  skip: ['grant'],
  'response.exposeReason': order(true, 'auto', false),
  failOpen: order('always', true, false),
  rejectionHook: ON,
  dangerouslyDisable: OFF,
  'allow.bots': ['named'],
  'allow.goodBots': ['grant']
};

// Not options of a layer's protection: handled before the layers are compared, or not comparable.
const NOT_COMPARED = new Set(['routes', 'preset', 'policyFile', 'exceptions', 'locked', 'projects', 'project', 'configVersion', 'environment',
  'secret', 'onBlock', 'log', 'stepUp', 'identify', 'clientIpHeader']);

function kindOf(segs) {
  const exact = SCHEMA[segs.join('.')];
  if (exact !== undefined) return exact;
  if (segs.length >= 3 && segs[0] === 'rules' && segs[1] === 'modes') return SCHEMA['rules.modes.*'];
  for (let keep = segs.length - 1; keep >= 1; keep--) {
    const k = SCHEMA[segs.slice(0, keep).concat(new Array(segs.length - keep).fill('*')).join('.')];
    if (k !== undefined) return k;
  }
  return undefined;
}

/** A rule-mode key as the policy reads it: the id, or the family prefix ending in a dot. */
function modeKey(key) {
  const k = String(key).toLowerCase();
  if (k.endsWith('.*')) return k.slice(0, -1);
  return k;
}

/** The state a table of rule modes gives a key: the same key, else the longest family that covers it. */
function modeFor(modes, key) {
  if (!isPlain(modes)) return undefined;
  const want = modeKey(key);
  let best;
  let bestLen = -1;
  for (const k of Object.keys(modes)) {
    const have = modeKey(k);
    if (have === want) return modes[k];
    const family = have.endsWith('.') ? have : have + '.';
    if (want.startsWith(family) && family.length > bestLen) { best = modes[k]; bestLen = family.length; }
  }
  return best;
}

function lookup(obj, segs) {
  let v = obj;
  for (let i = 0; i < segs.length; i++) {
    if (i === 2 && segs[0] === 'rules' && segs[1] === 'modes') return modeFor(v, segs.slice(2).join('.'));
    if (!isPlain(v)) {
      // "aiCrawlers: 'block'" is the short form of { mode: 'block' }
      if (i === 1 && segs[0] === 'aiCrawlers' && typeof v === 'string' && segs[1] === 'mode') return v;
      return undefined;
    }
    v = v[segs[i]];
  }
  return v;
}

function truthy(v) { return v !== false && v !== null && v !== undefined && v !== 0 && v !== '' && v !== 'off'; }

function number(v, kind) {
  if (v === null || v === undefined || v === false) return kind[2] === true ? Infinity : NaN;
  let n;
  try { n = kind[1] === 'b' ? parseBytes(v) : kind[1] === 'd' ? parseDuration(v) : (typeof v === 'number' ? v : NaN); } catch (_) { return NaN; }
  if (n === 0 && kind[2] === true) return Infinity;
  return n;
}

function entryKey(v) {
  if (typeof v === 'string') return v.trim().toLowerCase();
  if (v instanceof RegExp) return String(v);
  if (isPlain(v)) return String(v.name !== undefined ? v.name : (v.address !== undefined ? v.address : v.cidr)).trim().toLowerCase();
  return v; // a function is itself
}

function entries(v) {
  if (v === null || v === undefined || v === false) return [];
  return (Array.isArray(v) ? v : [v]).map(entryKey);
}

function added(from, to) {
  const have = new Set(entries(from));
  return entries(to).filter((e) => !have.has(e));
}

function proxyWidth(v) {
  if (v === false) return 0;
  if (v === undefined || v === null || v === 'auto') return 1;
  if (v === true) return 3;
  return 2;
}

function orderRank(values, v) {
  return values.indexOf(typeof v === 'string' ? v.toLowerCase() : v);
}

/**
 * Is `to` looser than `from`?
 * @param {Array} kind an entry of SCHEMA
 */
function looser(kind, from, to) {
  switch (kind[0]) {
    case 'on': return truthy(from) && !truthy(to);
    case 'off': return !truthy(from) && truthy(to);
    case 'max': return number(to, kind) > number(from, kind);
    case 'min': return number(to, kind) < number(from, kind);
    case 'order': {
      const a = orderRank(kind[1], from);
      const b = orderRank(kind[1], to);
      return a !== -1 && b !== -1 && b < a;
    }
    case 'rank': return kind[1][to] !== undefined && kind[1][from] !== undefined && kind[1][to] < kind[1][from];
    case 'state': {
      if (from === undefined) return false;
      try { return RANK[normState(to, 'state')] < RANK[normState(from, 'state')]; } catch (_) { return false; }
    }
    case 'tier': return TIERS.indexOf(to) !== -1 && TIERS.indexOf(from) !== -1 && TIERS.indexOf(to) < TIERS.indexOf(from);
    case 'grant':
    case 'named': return added(from, to).length !== 0;
    case 'restrict': return entries(from).length !== 0 && (entries(to).length === 0 || added(from, to).length !== 0);
    case 'deny': return added(to, from).length !== 0;
    case 'proxy': {
      const a = proxyWidth(from);
      const b = proxyWidth(to);
      return b > a || (a === 2 && b === 2 && added(from, to).length !== 0);
    }
    case 'present': return truthy(from) && !truthy(to);
    default: return false;
  }
}

/** A value as the report prints it. Never a secret: `present` options print as set or not set. */
function show(kind, v) {
  if (kind !== undefined && kind[0] === 'present') return truthy(v) ? '(set)' : '(not set)';
  if (kind !== undefined && kind[0] === 'named') return entries(v);
  if (v === undefined) return null;
  if (v === null || typeof v === 'number' || typeof v === 'boolean') return v;
  if (typeof v === 'string') return v.length > 120 ? v.slice(0, 120) + '...' : v;
  if (v instanceof RegExp) return String(v).slice(0, 120);
  if (typeof v === 'function') return '(function)';
  if (Array.isArray(v)) return v.slice(0, 40).map((e) => (typeof e === 'function' ? '(function)' : entryKey(e)));
  return '(set)';
}

/**
 * Visit every security setting `layer` sets. `above(segs)` is the value the layer above has.
 * @param {function(string[], Array, any, any)} visit (path, kind, valueAbove, value)
 */
function walk(layer, above, visit, segs) {
  const at = segs || [];
  for (const key of Object.keys(layer)) {
    let value = layer[key];
    if (value === undefined) continue;
    if (at.length === 0 && NOT_COMPARED.has(key)) continue;
    const path = at.concat(key);
    let kind = kindOf(path);
    let up = above(path);
    if (kind === SECTION) {
      // true means "the defaults"; a string is the short form some sections take
      if (key === 'aiCrawlers' && typeof value === 'string') value = { mode: value };
      if (key === 'aiCrawlers' && typeof up === 'string') up = { mode: up };
      const on = value !== false && value !== null;
      const upOn = up !== false && up !== null;
      visit(path, ON, upOn, on);
      // Below a section the layer above had switched off, everything is a tightening.
      if (on && upOn && isPlain(value)) walk(value, above, visit, path);
      continue;
    }
    if (kind === undefined) {
      if (isPlain(value)) { walk(value, above, visit, path); continue; }
      // A protection module switched off as a whole.
      if (at.length === 0 && value === false && DEFAULTS[key] === undefined) { visit(path, ON, up !== false, false); }
      continue;
    }
    if (kind[0] === 'neutral') continue;
    visit(path, kind, up, value);
  }
}

// ---- exceptions ---------------------------------------------------------------------------------

function parseDate(value, where) {
  const t = value instanceof Date ? value.getTime() : (typeof value === 'number' ? value : Date.parse(String(value)));
  if (!Number.isFinite(t)) throw new TypeError('ironwall: ' + where + ' must be a date (for example "2027-06-30")');
  return t;
}

function text(value, where) {
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > 200) throw new TypeError('ironwall: ' + where + ' must be a non-empty string of at most 200 characters');
  return value.trim();
}

function exceptionList(list, source, where) {
  if (list === undefined || list === null) return [];
  if (!Array.isArray(list)) throw new TypeError('ironwall: ' + where + ' must be an array of { path, reason, owner, expires }');
  return list.map((e, i) => {
    const at = where + '[' + i + ']';
    if (!isPlain(e)) throw new TypeError('ironwall: ' + at + ' must be an object { path, reason, owner, expires }');
    for (const k of Object.keys(e)) if (!['path', 'reason', 'owner', 'expires'].includes(k)) throw new TypeError('ironwall: unknown option "' + at + '.' + k + '"');
    return { path: text(e.path, at + '.path'), reason: text(e.reason, at + '.reason'), owner: text(e.owner, at + '.owner'), expires: parseDate(e.expires, at + '.expires'), source };
  });
}

function covers(exceptionPath, path) {
  if (path === exceptionPath) return true;
  if (!path.startsWith(exceptionPath)) return false;
  const next = path.charCodeAt(exceptionPath.length);
  return next === 46 || next === 91; // "." or "["
}

// ---- the organisation policy file ------------------------------------------------------------------

/**
 * Read an organisation policy: a JSON file with the same shape as the options, plus `locked`
 * and `exceptions`. A policy that was named and cannot be read stops the start: starting
 * without it would be a silent loosening.
 */
function loadPolicy(file) {
  if (typeof file !== 'string' || file.length === 0) throw new TypeError('ironwall: policyFile must be a path to a JSON file');
  const full = nodePath.resolve(file);
  let raw;
  try {
    if (fs.statSync(full).size > 1048576) throw new Error('larger than 1 MB');
    raw = fs.readFileSync(full, 'utf8');
  } catch (e) {
    throw new TypeError('ironwall: the organisation policy ' + full + ' cannot be read (' + (e && e.code ? e.code : String(e && e.message)) + ')');
  }
  let data;
  try { data = JSON.parse(raw); } catch (_) { throw new TypeError('ironwall: the organisation policy ' + full + ' is not valid JSON'); }
  if (!isPlain(data)) throw new TypeError('ironwall: the organisation policy ' + full + ' must be a JSON object');
  const locked = data.locked === undefined ? [] : data.locked;
  if (!Array.isArray(locked) || locked.some((p) => typeof p !== 'string' || p.length === 0)) throw new TypeError('ironwall: locked in the organisation policy must be an array of option paths');
  const options = {};
  for (const k of Object.keys(data)) if (k !== 'locked' && k !== 'exceptions' && k !== '__proto__') options[k] = data[k];
  return { file: full, options, locked, exceptions: exceptionList(data.exceptions, 'organisation', 'exceptions (organisation policy)') };
}

// ---- routes ------------------------------------------------------------------------------------------

/** routes: { 'POST /v1/withdrawals': { tier: 'critical' } } is the same as the array form. */
function routeList(routes) {
  if (routes === undefined || routes === null) return [];
  if (Array.isArray(routes)) return routes;
  if (typeof routes !== 'object') throw new TypeError('ironwall: routes must be an array or an object keyed by "METHOD /path"');
  return Object.keys(routes).map((key) => {
    const m = /^([A-Za-z,|]{1,80})\s{1,8}(\S.{0,2000})$/.exec(key);
    const spec = routes[key];
    if (!spec || typeof spec !== 'object') throw new TypeError('ironwall: routes["' + key + '"] must be an object');
    if (m === null) return Object.assign({ path: key }, spec);
    return Object.assign({ path: m[2], methods: m[1].split(/[,|]/) }, spec);
  });
}

function routeMethods(r) {
  return Array.isArray(r.methods) && r.methods.length !== 0 ? r.methods.map((m) => String(m).toUpperCase()).sort() : null;
}

/** The name a route goes by in exception paths and reports: "POST /v1/withdrawals", "/admin". */
function routeKey(r) {
  const methods = routeMethods(r);
  const p = r === null || r === undefined ? '' : r.path;
  const pathKey = typeof p === 'string' ? p.toLowerCase() : (p instanceof RegExp ? String(p) : (Array.isArray(p) ? p.map((x) => (typeof x === 'string' ? x.toLowerCase() : String(x))).join('|') : '(function)'));
  return (methods === null ? '' : methods.join(',') + ' ') + pathKey;
}

function methodsOverlap(a, b) {
  const x = routeMethods(a);
  const y = routeMethods(b);
  return x === null || y === null || x.some((m) => y.includes(m));
}

/** Does the string pattern `outer` match the literal path of `inner`? Same rules as util.compileMatcher. */
function patternCovers(outer, inner) {
  if (typeof outer !== 'string' || typeof inner !== 'string') return false;
  const o = outer.toLowerCase();
  const i = inner.toLowerCase().replace(/\*$/, '');
  if (o.endsWith('*')) return i.startsWith(o.slice(0, -1));
  return i === o || (i.startsWith(o) && (o.endsWith('/') || i.charCodeAt(o.length) === 47));
}

/**
 * What a route loosens against the values `above` gives.
 * `over` is the organisation route that covers it, when there is one.
 * @returns {Array<{path: string, basis: string[], kind: Array, from: any, to: any, viaRoute: boolean}>}
 */
function routeLoosenings(route, above, over) {
  const out = [];
  const name = 'routes[' + routeKey(route) + ']';
  const from = (field, basis) => (over !== null && over !== undefined && over[field] !== undefined ? { value: over[field], viaRoute: true } : { value: above(basis), viaRoute: false });
  const test = (field, kind, basis, value, base) => {
    if (looser(kind, base.value, value)) out.push({ path: name + '.' + field, basis, kind, from: base.value, to: value, viaRoute: base.viaRoute });
  };
  if (route.mode !== undefined) test('mode', SCHEMA.mode, ['mode'], route.mode, from('mode', ['mode']));
  if (route.skip === true) {
    const base = over !== null && over !== undefined && over.skip !== undefined ? { value: over.skip === true ? 'off' : 'block', viaRoute: true } : { value: above(['mode']), viaRoute: false };
    if (base.value !== 'off') out.push({ path: name + '.skip', basis: ['mode'], kind: SCHEMA.mode, from: false, to: true, viaRoute: base.viaRoute });
  }
  if (route.sensitivity !== undefined) test('sensitivity', SCHEMA.sensitivity, ['sensitivity'], route.sensitivity, from('sensitivity', ['sensitivity']));
  // Compared whatever covers it: against the organisation route's tier when one does, and
  // against the deployment's default tier when none does. Skipping the comparison when there is
  // no covering route meant a project could call any route "public" and nothing said so.
  if (route.tier !== undefined) test('tier', ['tier'], ['defaultTier'], route.tier, from('tier', ['defaultTier']));
  if (isPlain(route.rules)) {
    if (isPlain(route.rules.modes)) {
      for (const key of Object.keys(route.rules.modes)) {
        const viaRoute = over !== null && over !== undefined && isPlain(over.rules) ? modeFor(over.rules.modes, key) : undefined;
        const base = viaRoute !== undefined ? { value: viaRoute, viaRoute: true } : { value: above(['rules', 'modes', key]), viaRoute: false };
        test('rules.modes.' + key, ['state'], ['rules', 'modes', key], route.rules.modes[key], base);
      }
    }
    if (Array.isArray(route.rules.disable) && route.rules.disable.length !== 0) {
      const base = over !== null && over !== undefined && isPlain(over.rules) && over.rules.disable !== undefined ? { value: over.rules.disable, viaRoute: true } : { value: above(['rules', 'disable']), viaRoute: false };
      test('rules.disable', ['grant'], ['rules', 'disable'], route.rules.disable, base);
    }
  }
  if (route.allowHtml === true) test('allowHtml', OFF, ['rules', 'disable'], true, { value: over !== null && over !== undefined && over.allowHtml === true, viaRoute: false });
  if (route.rateLimit === false) test('rateLimit', ON, ['rateLimit'], false, from('rateLimit', ['rateLimit']));
  if (isPlain(route.limits)) {
    for (const k of ['body', 'upload']) {
      if (route.limits[k] === undefined) continue;
      const viaRoute = over !== null && over !== undefined && isPlain(over.limits) && over.limits[k] !== undefined;
      test('limits.' + k, ['max', 'b'], ['limits', k], route.limits[k], viaRoute ? { value: over.limits[k], viaRoute: true } : { value: above(['limits', k]), viaRoute: false });
    }
  }
  if (route.csrf === false) test('csrf', ON, ['csrf'], false, from('csrf', ['csrf']));
  if (route.dangerouslyAllowUnverifiedAutomation === true) {
    out.push({ path: name + '.dangerouslyAllowUnverifiedAutomation', basis: ['allow'], kind: OFF, from: false, to: true, viaRoute: over !== null && over !== undefined && over.dangerouslyAllowUnverifiedAutomation !== undefined });
  }
  return out;
}

/** Fields of `over` that `route` does not set, taken over; rule modes and limits key by key. */
function inherit(route, over) {
  const out = Object.assign({}, route);
  for (const k of Object.keys(over)) {
    if (k === 'path' || k === 'methods') continue;
    if (out[k] === undefined) out[k] = over[k];
    else if (isPlain(out[k]) && isPlain(over[k])) out[k] = merge(over[k], out[k]);
  }
  return out;
}

/**
 * One list from the layers' routes. The first matching route decides, so:
 *  - a project route with the same key as an organisation route is one entry: the project's
 *    fields over the organisation's;
 *  - a project route below an organisation route ("/admin/reports" under "/admin") comes
 *    first and takes over what it does not set itself;
 *  - an organisation route a project route would shadow goes before that project route;
 *  - preset routes go last.
 * @returns {{routes: object[], pairs: Array<{route: object, over: object|null}>}}
 */
function composeRoutes(orgRoutes, projectRoutes, presetRoutes) {
  const list = [];
  const pairs = [];
  const org = orgRoutes.map((r) => ({ route: r, key: routeKey(r), used: false }));
  for (const r of projectRoutes) {
    if (!isPlain(r)) { list.push(r); continue; }
    const key = routeKey(r);
    let over = null;
    for (const o of org) {
      if (o.key === key) { over = o; o.used = true; break; }
      // Overlap, not containment: an organisation route governs the methods it names whether or
      // not the project route names more. Requiring the project's methods to be a subset let a
      // route escape its organisation policy by listing one extra method. Inheriting a setting
      // onto a wider route only ever applies the organisation's value to more requests.
      if (over === null && methodsOverlap(o.route, r) && patternCovers(o.route.path, r.path)) over = o;
    }
    const entry = over === null ? r : inherit(r, over.route);
    list.push(entry);
    pairs.push({ route: r, over: over === null ? null : over.route });
  }
  for (const o of org) {
    if (o.used) continue;
    // Before the first project route that would answer for this path instead of it.
    let at = list.length;
    for (let i = 0; i < list.length; i++) {
      const p = list[i];
      if (!isPlain(p)) continue;
      const shadows = typeof p.path !== 'string' || typeof o.route.path !== 'string'
        ? typeof p.path !== 'string'
        : (methodsOverlap(p, o.route) && patternCovers(p.path, o.route.path));
      if (shadows) { at = i; break; }
    }
    if (typeof o.route.path !== 'string') at = 0;
    list.splice(at, 0, o.route);
  }
  for (const r of presetRoutes) list.push(isPlain(r) ? Object.assign({ fromPreset: true }, r) : r);
  return { routes: list, pairs };
}

// ---- composing the layers ------------------------------------------------------------------------------

function withoutKeys(obj, keys) {
  const out = {};
  for (const k of Object.keys(obj)) if (!keys.includes(k) && k !== '__proto__') out[k] = obj[k];
  return out;
}

function drop(obj, segs) {
  let v = obj;
  for (let i = 0; i < segs.length - 1; i++) { v = v[segs[i]]; if (!isPlain(v)) return; }
  delete v[segs[segs.length - 1]];
}

const LAYER_ONLY = ['preset', 'policyFile', 'exceptions', 'locked', 'projects', 'project'];

/**
 * Put the layers together.
 * @param {object} input
 * @param {object} input.project the project's options (already migrated, a project already selected)
 * @param {object|null} input.policy what loadPolicy returned, or null
 * @param {number} input.now
 * @returns {{options: object, loosened: object[], exceptions: object[], expired: object[], preset: string|null}}
 * @throws {TypeError} when the project loosens an organisation value without a valid exception
 */
function compose(input) {
  const project = input.project;
  const policy = input.policy || null;
  const now = input.now;

  const orgOptions = policy === null ? {} : policy.options;
  const orgRaw = merge(orgOptions.preset !== undefined ? preset(orgOptions.preset) : {}, withoutKeys(orgOptions, LAYER_ONLY));
  const locked = policy === null ? [] : policy.locked;
  const exceptions = (policy === null ? [] : policy.exceptions).concat(exceptionList(project.exceptions, 'project', 'exceptions'));
  const expired = exceptions.filter((e) => e.expires <= now);

  const defaultsAt = (segs) => lookup(DEFAULTS, segs);
  const orgAt = (segs) => { const v = lookup(orgRaw, segs); return v !== undefined ? v : defaultsAt(segs); };
  const isLocked = (path) => locked.some((l) => covers(l, path));
  const enforced = (segs, path) => policy !== null && (lookup(orgRaw, segs) !== undefined || isLocked(path) || isLocked(segs.join('.')));
  const exceptionFor = (path, organisationOnly) => {
    let stale = null;
    for (const e of exceptions) {
      if (!covers(e.path, path) || (organisationOnly && e.source !== 'organisation')) continue;
      if (e.expires > now) return { valid: e, stale: null };
      stale = e;
    }
    return { valid: null, stale };
  };

  // The project's preset tightens where it can and never loosens what the organisation set.
  const projectPreset = merge({}, project.preset !== undefined ? preset(project.preset) : {});
  if (policy !== null) {
    const weaker = [];
    walk(withoutKeys(projectPreset, ['routes']), orgAt, (segs, kind, up, value) => { if (enforced(segs, segs.join('.')) && looser(kind, up, value)) weaker.push(segs); });
    for (const segs of weaker) drop(projectPreset, segs);
  }
  const own = withoutKeys(project, LAYER_ONLY);

  const refused = [];
  const refuse = (path, kind, from, to, lockedPath) => {
    const found = exceptionFor(path, lockedPath);
    if (found.valid !== null) return found.valid;
    let why = 'the organisation policy sets it to ' + JSON.stringify(show(kind, from)) + ' and ' + JSON.stringify(show(kind, to)) + ' is looser';
    if (found.stale !== null) why += '; the exception for it expired on ' + new Date(found.stale.expires).toISOString().slice(0, 10);
    else if (lockedPath) why += '; the path is locked, so the exception has to be in the organisation policy file';
    else why += '; add { path: "' + path + '", reason, owner, expires } to exceptions if this is approved';
    refused.push(path + ': ' + why);
    return null;
  };

  if (policy !== null) {
    walk(withoutKeys(own, ['routes']), orgAt, (segs, kind, up, value) => {
      const path = segs.join('.');
      if (enforced(segs, path) && looser(kind, up, value)) refuse(path, kind, up, value, isLocked(path));
    });
  }

  const composed = composeRoutes(routeList(orgRaw.routes), routeList(own.routes), routeList(projectPreset.routes));
  if (policy !== null) {
    for (const pair of composed.pairs) {
      for (const l of routeLoosenings(pair.route, orgAt, pair.over)) {
        if (l.viaRoute || enforced(l.basis, l.basis.join('.'))) refuse(l.path, l.kind, l.from, l.to, isLocked(l.path) || isLocked(l.basis.join('.')));
      }
    }
  }
  if (refused.length !== 0) {
    throw new TypeError('ironwall: the configuration loosens the organisation policy (' + policy.file + ') without an approved exception:\n  ' + refused.join('\n  '));
  }

  const options = merge(merge(withoutKeys(orgRaw, ['routes']), withoutKeys(projectPreset, ['routes'])), withoutKeys(own, ['routes']));
  options.routes = composed.routes;

  // Everything that is weaker than the package's defaults, whoever set it.
  const loosened = [];
  const record = (path, kind, from, to) => {
    const e = exceptionFor(path, false).valid;
    const item = { option: path, from: show(kind, from), to: show(kind, to) };
    if (e !== null) { item.owner = e.owner; item.reason = e.reason; item.until = new Date(e.expires).toISOString(); item.approvedBy = e.source; }
    loosened.push(item);
  };
  walk(withoutKeys(options, ['routes']), defaultsAt, (segs, kind, up, value) => {
    if (kind[0] === 'state') {
      // The rule's own default is not known here; switching a rule off is a loosening whatever it was.
      let off = false;
      try { off = normState(value, 'state') === 'off'; } catch (_) { off = false; }
      if (off) record(segs.join('.'), kind, '(rule default)', 'off');
      return;
    }
    if (looser(kind, up, value)) record(segs.join('.'), kind, up, value);
  });
  const finalAt = (segs) => { const v = lookup(options, segs); return v !== undefined ? v : defaultsAt(segs); };
  for (const r of composed.routes) {
    if (!isPlain(r) || r.fromPreset === true) continue;
    for (const l of routeLoosenings(r, finalAt, null)) {
      if (l.kind[0] === 'state' && l.from === undefined) continue;
      record(l.path, l.kind, l.from, l.to);
    }
    if (isPlain(r.rules) && isPlain(r.rules.modes)) {
      for (const key of Object.keys(r.rules.modes)) {
        let off = false;
        try { off = normState(r.rules.modes[key], 'state') === 'off'; } catch (_) { off = false; }
        if (off && finalAt(['rules', 'modes', key]) === undefined) record('routes[' + routeKey(r) + '].rules.modes.' + key, ['state'], '(rule default)', 'off');
      }
    }
  }

  return { options, loosened, exceptions, expired, preset: project.preset !== undefined ? project.preset : (orgOptions.preset !== undefined ? orgOptions.preset : null), policyFile: policy === null ? null : policy.file };
}

// ---- secrets -------------------------------------------------------------------------------------------

/**
 * A secret option: the value itself, or { env: 'NAME' } to take it from the environment.
 * A literal in a configuration file that was loaded by path is reported: files are committed,
 * copied and read by people who should not hold the key.
 * @param {object} meta { file: string|null, warnings: Array }
 * @returns {any} the value (a string when it was resolved; anything else is the caller's to refuse)
 */
function secretValue(spec, where, meta) {
  if (isPlain(spec) && typeof spec.env === 'string' && Object.keys(spec).length === 1) {
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(spec.env)) throw new TypeError('ironwall: ' + where + '.env must be the name of an environment variable');
    const v = process.env[spec.env];
    if (v === undefined || v === '') throw new TypeError('ironwall: ' + where + ' names the environment variable ' + spec.env + ', which is not set');
    return v;
  }
  if (typeof spec === 'string' && meta !== undefined && meta !== null && meta.file) {
    meta.warnings.push({
      code: 'secret.literal',
      message: where + ' is written out in ' + nodePath.basename(meta.file) + '. Keep keys out of configuration files: use ' + where + ': { env: "NAME" } and set the variable in the secret store.'
    });
  }
  return spec;
}

// ---- configuration versions ------------------------------------------------------------------------------

const CONFIG_VERSION = 2;

/**
 * Bring options written for an older version up to the current one.
 * Version 1 is every configuration written before `configVersion` existed. What changed:
 *   routes[].rateLimit.windowMs   -> routes[].rateLimit.window
 *   allowlist: ['address']        -> allowlist: [{ address, owner, expires }]   (still read, reported)
 *   aiCrawlers.allow              -> allow.goodBots / allow.bots               (still read, reported)
 * A configuration that says configVersion: 2 may not use the old forms.
 * @returns {object} options in the current shape (a copy when anything changed)
 */
function migrate(options, warnings, where) {
  const version = options.configVersion === undefined ? 1 : options.configVersion;
  if (version !== 1 && version !== CONFIG_VERSION) {
    throw new TypeError('ironwall: configVersion must be 1 or ' + CONFIG_VERSION + (typeof version === 'number' && version > CONFIG_VERSION ? ' (this configuration was written for a newer ironwall)' : ''));
  }
  const prefix = where || '';
  const old = (path, advice) => {
    if (version === CONFIG_VERSION) throw new TypeError('ironwall: ' + prefix + path + ' is a version 1 form and this configuration says configVersion: ' + CONFIG_VERSION + '. ' + advice);
    warnings.push({ code: 'config.deprecated', message: prefix + path + ' is deprecated. ' + advice });
  };
  let out = options;
  const routes = options.routes === undefined || options.routes === null ? [] : routeList(options.routes);
  let routesChanged = false;
  const migrated = routes.map((r, i) => {
    if (!isPlain(r) || !isPlain(r.rateLimit) || r.rateLimit.windowMs === undefined) return r;
    old('routes[' + i + '].rateLimit.windowMs', 'Use rateLimit.window (milliseconds or a string such as "1m").');
    routesChanged = true;
    const rl = withoutKeys(r.rateLimit, ['windowMs']);
    if (rl.window === undefined) rl.window = r.rateLimit.windowMs;
    return Object.assign({}, r, { rateLimit: rl });
  });
  if (routesChanged) out = Object.assign({}, out, { routes: migrated });
  if (Array.isArray(options.allowlist) && options.allowlist.some((e) => typeof e === 'string')) {
    old('allowlist entries as plain addresses', 'Give each entry an owner and an end date: { address, owner, expires }. A bypass with no end date is never reviewed.');
  }
  if (isPlain(options.aiCrawlers) && Array.isArray(options.aiCrawlers.allow) && options.aiCrawlers.allow.length !== 0) {
    old('aiCrawlers.allow', 'It admits a crawler by its user-agent alone, which anybody can send. Use allow.goodBots or a verified entry in allow.bots.');
  }
  return out;
}

module.exports = {
  SCHEMA, CONFIG_VERSION, kindOf, looser, show, walk, lookup, modeFor, covers,
  loadPolicy, exceptionList, parseDate, text,
  routeList, routeKey, routeLoosenings, composeRoutes, compose, secretValue, migrate
};
