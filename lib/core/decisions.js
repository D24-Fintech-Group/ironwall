'use strict';

/**
 * The open decisions: the short list of things only the team can answer.
 *
 * Two sources are merged. Protection modules raise questions at startup (a module that needs
 * to know which header carries the tenant asks for it); the learning store derives the rest
 * from what it has seen: routes that answer without a credential, origins other sites call
 * from, routes that change state and have no tier, rules that are ready to enforce but need a
 * person to say so. Every decision carries the answer the package would give and the counts
 * that answer rests on, so that closing it is a review, not an investigation.
 *
 * The counts are the store's weighted counts: a client that is new and anonymous, or that
 * has findings against it, adds a tenth of a request. Somebody who wants a route declared
 * public or an origin trusted cannot get it suggested by asking often.
 */

const DAY = 86400000;
const MAX_OPEN = 200;
const MAX_PER_KIND = 50;

// Files a browser fetches for a page. They are grouped by folder: one decision, not one per file.
const STATIC_EXT = new Set(['css', 'js', 'mjs', 'map', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'webp', 'avif', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'webmanifest']);
// Words in a path that say a mistake there costs money or an account.
const CRITICAL = new Set(['pay', 'payment', 'payments', 'payout', 'payouts', 'transfer', 'transfers', 'withdraw', 'withdrawal', 'withdrawals', 'refund', 'refunds',
  'charge', 'charges', 'checkout', 'wallet', 'wallets', 'invoice', 'invoices', 'billing', 'bank', 'card', 'cards', 'password', 'passwd', 'mfa', '2fa', 'otp',
  'secret', 'secrets', 'apikey', 'apikeys', 'token', 'tokens', 'admin', 'role', 'roles', 'permission', 'permissions', 'impersonate']);
// Words in a path that say the route was probably not meant for everybody.
const PRIVATE = new Set(['admin', 'internal', 'debug', 'account', 'accounts', 'billing', 'settings', 'profile', 'private', 'manage', 'management', 'dashboard',
  'config', 'export', 'exports', 'backup', 'backups', 'users', 'user', 'me', 'orders', 'invoices', 'metrics', 'actuator']);

function words(path) { return path.split(/[^a-z0-9]/); }

function hasWord(path, set) {
  const w = words(path);
  for (let i = 0; i < w.length; i++) if (w[i].length !== 0 && set.has(w[i])) return true;
  return false;
}

/** One decimal is enough for a count a person reads. */
function fmt(n) { return String(Math.round(n * 10) / 10); }

function count(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }

function day(ms) { return new Date(ms).toISOString().slice(0, 10); }

/** "/assets/app.3f9a.js" -> "/assets/*"; null when the path is not a static file in a folder. */
function staticGroup(path) {
  const slash = path.lastIndexOf('/');
  const dot = path.lastIndexOf('.');
  if (slash <= 0 || dot < slash || !STATIC_EXT.has(path.slice(dot + 1))) return null;
  return path.slice(0, slash) + '/*';
}

/** The tier a state-changing route probably belongs in, from its path and who calls it. */
function suggestTier(route) {
  if (hasWord(route.path, CRITICAL)) return 'critical';
  const ok = route.st[2];
  if (ok > 0 && route.anonOk >= 0.8 * ok) return 'public';
  return 'sensitive';
}

function ruleDecisions(store, now, out) {
  for (const rec of store.rules.values()) {
    const v = store.ruleView(rec, now);
    if (v.overridden) continue;
    const days = Math.floor(v.age / DAY);
    if (v.learning && v.legit > 0) {
      const routes = v.conflicts.slice(0, 8);
      out.push({
        id: 'rule.conflict:' + v.id, module: 'learn', kind: 'rule',
        question: 'Rule ' + v.id + ' is learning and would have stopped ' + count(v.legit, 'client') + ' that looked legitimate. Is that traffic meant to be allowed?',
        suggestion: routes.length !== 0 ? 'keep it learning there: routes["' + routes[0] + '"].rules.modes["' + v.id + '"] = "learn"' + (routes.length > 1 ? ' (and ' + (routes.length - 1) + ' more)' : '') : 'keep ' + v.id + ' in learn',
        evidence: count(v.hits, 'hit') + ' from ' + count(v.clients, 'client') + ', ' + v.legit + ' of them signed in or answered normally before and after' + (routes.length !== 0 ? '; on ' + routes.join(', ') : ''),
        answer: routes.length !== 0 ? { rule: v.id, routes, mode: 'learn' } : null, weight: 1e9 + v.legit
      });
    } else if (v.status === 'demoted') {
      out.push({
        id: 'rule.demoted:' + v.id, module: 'learn', kind: 'rule',
        question: 'Rule ' + v.id + ' was moved down to ' + v.state + (rec.move !== null && rec.move.reason ? ': ' + rec.move.reason : '') + '. Was it stopping real users?',
        suggestion: 'leave it at ' + v.state + ' until the cause is known; wall.learn.promote("' + v.id + '") restores it',
        evidence: count(v.reports, 'operator report') + ', acted ' + count(v.acted, 'time') + (rec.move !== null ? ', moved on ' + day(rec.move.at) : ''),
        answer: null, weight: 1e9
      });
    } else if (v.learning && v.ready && v.certainty === 'app') {
      out.push({
        id: 'rule.ready:' + v.id, module: 'learn', kind: 'rule',
        question: 'Rule ' + v.id + ' has watched ' + fmt(v.requests) + ' requests over ' + days + ' days and never would have stopped a client that looked legitimate. Enforce it?',
        suggestion: 'rules.modes["' + v.id + '"] = "' + v.target + '"',
        evidence: count(v.hits, 'hit') + ' from ' + count(v.clients, 'client') + ', none signed in or answering normally before and after',
        answer: { rule: v.id, mode: v.target }, weight: 1e8 + v.requests
      });
    }
  }
}

function routeDecisions(store, out) {
  const min = store.cfg.minEvidence;
  const groups = new Map();
  for (const r of store.routes.values()) {
    if (r.method === 'WS' || r.method === '') continue;
    // ---- answered without a credential, and nobody has said whether that is meant -----------------
    if (r.pub === undefined && r.anonOk > 0) {
      const group = r.method === 'GET' || r.method === 'HEAD' ? staticGroup(r.path) : null;
      if (group !== null) {
        const key = r.method + ' ' + group;
        const g = groups.get(key);
        if (g === undefined) groups.set(key, { files: 1, anonOk: r.anonOk, anonHits: r.anonHits, hits: r.hits });
        else { g.files++; g.anonOk += r.anonOk; g.anonHits += r.anonHits; g.hits += r.hits; }
      } else if (r.anonOk >= min) {
        const shut = hasWord(r.path, PRIVATE) || hasWord(r.path, CRITICAL);
        out.push({
          id: 'route.public:' + r.key, module: 'learn', kind: 'public',
          question: shut ? r.key + ' answers without a credential, and its name says it is not for everybody. Is it meant to be public?' : 'Is ' + r.key + ' meant to be reachable without signing in?',
          suggestion: 'routes["' + r.key + '"].public = ' + (shut ? 'false' : 'true'),
          evidence: r.anonHits + ' of ' + r.hits + ' requests carried no credential and were answered 2xx (weight ' + fmt(r.anonOk) + '; seen since ' + day(r.firstSeen) + ')',
          answer: { route: r.key, set: { public: !shut } }, weight: r.anonOk
        });
      }
    }
    // ---- changes state, and nobody has said what a mistake there costs ---------------------------------
    if (r.write && !r.tierSet && r.w >= min) {
      const tier = suggestTier(r);
      const withCred = r.w > 0 ? Math.round(100 * Math.max(r.cred, r.ident) / r.w) : 0;
      out.push({
        id: 'route.tier:' + r.key, module: 'learn', kind: 'tier',
        question: 'What does a mistake on ' + r.key + ' cost? It changes state and has no tier.',
        suggestion: 'routes["' + r.key + '"].tier = "' + tier + '"',
        evidence: count(r.hits, 'request') + ' (weight ' + fmt(r.w) + '), ' + withCred + '% with a credential; tier now: ' + r.tier + ' (the default)',
        answer: { route: r.key, set: { tier } }, weight: r.w
      });
    }
  }
  for (const [key, g] of groups) {
    if (g.anonOk < min) continue;
    out.push({
      id: 'route.public:' + key, module: 'learn', kind: 'public',
      question: 'Are the static files under ' + key.slice(key.indexOf(' ') + 1, -1) + ' meant to be reachable without signing in?',
      suggestion: 'routes["' + key + '"].public = true',
      evidence: count(g.files, 'file') + ', ' + g.anonHits + ' of ' + g.hits + ' requests carried no credential and were answered 2xx (weight ' + fmt(g.anonOk) + ')',
      answer: { route: key, set: { public: true } }, weight: g.anonOk
    });
  }
}

function originDecisions(store, out) {
  const min = store.cfg.minEvidence;
  const origins = new Map();
  for (const r of store.routes.values()) {
    if (r.facets === null) continue;
    const all = r.facets.get('origin');
    if (all === undefined) continue;
    const good = r.facets.get('origin.ok');
    for (const [origin, e] of all) {
      let o = origins.get(origin);
      if (o === undefined) { o = { w: 0, ok: 0, routes: 0, first: e[1] }; origins.set(origin, o); }
      o.w += e[0];
      o.routes++;
      if (e[1] < o.first) o.first = e[1];
      const g = good === undefined ? undefined : good.get(origin);
      if (g !== undefined) o.ok += g[0];
    }
  }
  for (const [origin, o] of origins) {
    if (o.w < min) continue;
    // Only requests that carried a credential and that the application answered say the origin is one of the team's own.
    const allow = o.ok >= min;
    out.push({
      id: 'origin:' + origin, module: 'learn', kind: 'origin',
      question: 'Pages on ' + origin + ' call this application. Is that origin yours?',
      suggestion: allow ? 'csrf.trustedOrigins: add "' + origin + '"' : 'deny (leave it out of csrf.trustedOrigins)',
      evidence: 'weight ' + fmt(o.w) + ' on ' + count(o.routes, 'route') + ', ' + fmt(o.ok) + ' of it signed in and answered by the application; seen since ' + day(o.first),
      answer: { origin, allow }, weight: o.w
    });
  }
}

/**
 * Everything the store can derive from traffic, strongest evidence first within each kind.
 * @returns {Array<object>} decisions without their age
 */
function derive(store, now) {
  const rules = [];
  const routes = [];
  const origins = [];
  ruleDecisions(store, now, rules);
  routeDecisions(store, routes);
  originDecisions(store, origins);
  const byWeight = (a, b) => b.weight - a.weight || (a.id < b.id ? -1 : 1);
  const top = (list) => list.sort(byWeight).slice(0, MAX_PER_KIND);
  return { rules: top(rules), routes: top(routes), origins: top(origins) };
}

class Decisions {
  /** @param {object} store the LearnStore the derived decisions and the ages come from */
  constructor(store) {
    this.store = store;
  }

  /**
   * The open decisions: rules first, then what the modules asked at startup, then routes and origins.
   * @param {number} now
   * @param {Array<object>} [startup] decisions raised at startup ({ id, module, question, suggestion, evidence })
   * @returns {Array<{id, module, kind, question, suggestion, evidence, answer, since, age, ageDays}>}
   */
  list(now, startup) {
    const store = this.store;
    const open = [];
    const ids = new Set();
    const push = (d) => {
      if (open.length >= MAX_OPEN || ids.has(d.id) || store.closed.has(d.id)) return;
      ids.add(d.id);
      open.push({ id: d.id, module: d.module || 'core', kind: d.kind || 'startup', question: d.question, suggestion: d.suggestion || '', evidence: d.evidence || '', answer: d.answer === undefined ? null : d.answer, since: 0, age: 0, ageDays: 0 });
    };
    const derived = derive(store, now);
    for (const d of derived.rules) push(d);
    if (Array.isArray(startup)) for (const d of startup) if (d !== null && typeof d === 'object' && typeof d.id === 'string' && typeof d.question === 'string') push(d);
    for (const d of derived.routes) push(d);
    for (const d of derived.origins) push(d);
    // A decision's age starts when it was first open, and the store remembers that across restarts.
    const track = store.readOnly !== true;
    for (const d of open) {
      let since = store.marks.get(d.id);
      if (since === undefined) {
        since = now;
        if (track) { store.marks.set(d.id, since); store.dirty = true; }
      }
      d.since = since;
      d.age = Math.max(0, now - since);
      d.ageDays = Math.floor(d.age / DAY);
    }
    if (track && store.marks.size > open.length) {
      for (const id of store.marks.keys()) if (!ids.has(id)) store.marks.delete(id);
    }
    return open;
  }
}

/**
 * The suggested answers as a plain options object: routes with `public` and `tier`, trusted
 * origins, rule modes globally and per route, and the decisions answered with "no".
 */
function proposal(open) {
  const routes = {};
  const origins = [];
  const modes = {};
  const decided = {};
  const route = (key) => (routes[key] === undefined ? (routes[key] = {}) : routes[key]);
  for (const d of open) {
    const a = d.answer;
    if (a === null || a === undefined) continue;
    if (d.kind === 'public' || d.kind === 'tier') Object.assign(route(a.route), a.set);
    else if (d.kind === 'origin') {
      if (a.allow) origins.push(a.origin); else decided[d.id] = 'deny';
    } else if (d.kind === 'rule') {
      if (Array.isArray(a.routes)) {
        for (const key of a.routes) {
          const r = route(key);
          if (r.rules === undefined) r.rules = { modes: {} };
          r.rules.modes[a.rule] = a.mode;
        }
      } else modes[a.rule] = a.mode;
    }
  }
  const out = {};
  if (Object.keys(routes).length !== 0) out.routes = routes;
  if (origins.length !== 0) out.csrf = { trustedOrigins: origins.sort() };
  if (Object.keys(modes).length !== 0) out.rules = { modes };
  if (Object.keys(decided).length !== 0) out.learn = { decided };
  return out;
}

module.exports = { Decisions, derive, proposal, staticGroup, suggestTier, MAX_OPEN };
