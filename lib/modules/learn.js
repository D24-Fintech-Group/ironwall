'use strict';

/**
 * Learning: the firewall watches the application before it enforces what it cannot know.
 *
 * This module decides nothing about a request. It runs after the response has been sent
 * (`done`) and when the firewall reports a decision (`event`), and keeps the store of
 * lib/core/learn.js up to date:
 *
 *   - what every route looks like (who calls it, with what, from where);
 *   - what every rule in learn would have done, and to whom (shadow evaluation);
 *   - which rules have earned their promotion out of learn, and which have to come down
 *     because they were seen acting against clients that look legitimate;
 *   - the open decisions and the configuration it would propose.
 *
 * Nothing learned changes the configuration by itself. Rules move between learn, guard and
 * block (logged, remembered, reversible); routes, origins and tiers are only ever proposed,
 * in a file the team reviews and switches on with learn.apply.
 */

const path = require('node:path');
const R = require('../core/request');
const { PatternTable, RANK } = require('../core/policy');
const { originAllowed } = require('../csrf');
const { parseDuration } = require('../util');
const L = require('../core/learn');

const VERSION = require('../../package.json').version;
let catalog = null;
try { catalog = require('../core/catalog'); } catch (_) { catalog = null; }

const OPTIONS = ['dir', 'persist', 'readOnly', 'apply', 'promoteAfter', 'promoteRequests', 'demoteAfter', 'demoteWindow', 'newClientAfter', 'minEvidence', 'routeRequests', 'maxRoutes', 'maxFields', 'decided', 'now'];
const SCOPES = ['all', 'write', 'auth', 'llm', 'graphql'];
// Rule families that only ever see part of the traffic: their promotion counts that part.
const FAMILY_SCOPE = { csrf: 'write', llm: 'llm', graphql: 'graphql', auth: 'auth' };
const NO_CSRF = { origins: new Set(), hostMatch: null };
const SAMPLE = { ':n': '1', ':uuid': '00000000-0000-4000-8000-000000000000', ':hex': '0123456789abcdef', ':id': 'a1b2c3d4e5f6a7b8c9d0e' };
const TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]s$/;

/** A test run must not leave state for the next one, or read what the last one left. */
function underTest() {
  return process.env.NODE_ENV === 'test' || process.env.NODE_TEST_CONTEXT !== undefined || (typeof process.argv[1] === 'string' && TEST_FILE.test(process.argv[1]));
}

function duration(value, name, fallback) {
  if (value === undefined) return fallback;
  let ms;
  try { ms = parseDuration(value, fallback); } catch (_) { ms = NaN; }
  if (!Number.isFinite(ms) || ms < 0) throw new TypeError('ironwall: learn.' + name + ' must be a duration such as "7d", "12h" or a number of milliseconds');
  return ms;
}

function whole(value, name, fallback, min, max) {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < min || value > max) throw new TypeError('ironwall: learn.' + name + ' must be a whole number from ' + min + ' to ' + max);
  return value;
}

/** Put the routes of a reviewed file behind the routes of the options: what the team wrote itself is matched first. */
function mergeRoutes(cfg, merged) {
  for (const r of merged.routes) {
    if (r.method === 'WS') continue;
    const entry = { match: L.routeMatcher(r.path), index: cfg.routes.length, pattern: r.path, methods: new Set([r.method]), skip: false, skipRules: null, learned: true };
    if (r.tier !== undefined) entry.tier = r.tier;
    if (r.public !== undefined) entry.public = r.public;
    if (r.modes.length !== 0) {
      entry.modes = new PatternTable();
      for (const [id, state] of r.modes) entry.modes.set(id, state);
    }
    cfg.routes.push(entry);
  }
}

function familyOf(id) {
  const dot = id.indexOf('.');
  return dot === -1 ? id : id.slice(0, dot);
}

/** Does the request carry something that says who is calling: a credential header or a session cookie. */
function carriesCredential(ctx) {
  if (ctx.sessionId !== undefined && ctx.sessionId !== '') return true;
  const h = ctx.req.headers;
  if (h.authorization !== undefined || h['x-api-key'] !== undefined || h['x-auth-token'] !== undefined) return true;
  if (h.cookie === undefined) return false;
  for (const name of R.cookies(ctx).keys()) if (R.SESSION_COOKIE.test(name)) return true;
  return false;
}

module.exports = {
  name: 'learn',
  rules: [
    // The learned shape of a route, evaluated on live traffic. It needs the application's own traffic to mean
    // anything, so it records; a person switches it on once the open decision shows it touches nobody real.
    { id: 'learn.unknown-field', title: 'a body field the route has not been sent by its real clients', spec: ['REAL-08', 'ONE-06'], certainty: 'app', category: 'schema', weight: 10 }
  ],

  configure(options, cfg) {
    const o = options === undefined ? {} : options;
    if (o === null || typeof o !== 'object' || Array.isArray(o)) throw new TypeError('ironwall: learn must be an object, true or false');
    for (const k of Object.keys(o)) if (!OPTIONS.includes(k)) throw new TypeError('ironwall: unknown option "learn.' + k + '"');
    if (o.dir !== undefined && (typeof o.dir !== 'string' || o.dir.length === 0)) throw new TypeError('ironwall: learn.dir must be a directory path');
    if (o.persist !== undefined && typeof o.persist !== 'boolean') throw new TypeError('ironwall: learn.persist must be true or false');
    if (o.readOnly !== undefined && typeof o.readOnly !== 'boolean') throw new TypeError('ironwall: learn.readOnly must be true or false');
    if (o.apply !== undefined && typeof o.apply !== 'boolean' && (typeof o.apply !== 'string' || o.apply.length === 0)) throw new TypeError('ironwall: learn.apply must be true, false or the path of a file written by "ironwall apply"');
    if (o.now !== undefined && typeof o.now !== 'function') throw new TypeError('ironwall: learn.now must be a function returning epoch milliseconds');
    if (o.demoteAfter !== undefined && o.demoteAfter !== false && (!Number.isInteger(o.demoteAfter) || o.demoteAfter < 1)) throw new TypeError('ironwall: learn.demoteAfter must be a whole number of clients, or false');
    const D = L.DEFAULTS;
    const settings = {
      dir: null,
      // Read what a running firewall has learned without ever writing over it: for commands and reports.
      readOnly: o.readOnly === true,
      promoteAfter: duration(o.promoteAfter, 'promoteAfter', D.promoteAfter),
      promoteRequests: whole(o.promoteRequests, 'promoteRequests', D.promoteRequests, 0, 1e12),
      demoteAfter: o.demoteAfter === false ? 0 : (o.demoteAfter === undefined ? D.demoteAfter : o.demoteAfter),
      demoteWindow: duration(o.demoteWindow, 'demoteWindow', D.demoteWindow),
      newClientMs: duration(o.newClientAfter, 'newClientAfter', D.newClientMs),
      minEvidence: whole(o.minEvidence, 'minEvidence', D.minEvidence, 1, 1e9),
      routeRequests: whole(o.routeRequests, 'routeRequests', D.routeRequests, 1, 1e9),
      maxRoutes: whole(o.maxRoutes, 'maxRoutes', D.maxRoutes, 10, 100000),
      maxFields: whole(o.maxFields, 'maxFields', D.maxFields, 1, 200),
      now: o.now || null,
      decided: L.readDecided(o.decided, 'learn.decided'),
      learned: null, learnedFile: ''
    };
    // Persistence: on by default, in .ironwall/ of the working directory; IRONWALL_LEARN_DIR names another place or "off".
    const env = process.env.IRONWALL_LEARN_DIR;
    const dir = o.dir !== undefined ? o.dir : (typeof env === 'string' && env.length !== 0 && env !== 'off' ? env : undefined);
    const persist = o.persist !== undefined ? o.persist : (dir !== undefined || o.readOnly === true || (env !== 'off' && !underTest()));
    if (persist) settings.dir = path.resolve(dir !== undefined ? dir : path.join(process.cwd(), '.ironwall'));
    if (o.apply !== undefined && o.apply !== false) {
      settings.learnedFile = path.resolve(o.apply === true ? path.join(process.cwd(), L.LEARNED_FILE) : o.apply);
      settings.learned = L.readLearned(settings.learnedFile);
      if (settings.learned !== null) mergeRoutes(cfg, settings.learned.merged);
    }
    return settings;
  },

  create(guard, settings) {
    const cfg = guard.cfg;
    const policy = guard.policy;
    const clock = settings.now !== null ? settings.now : Date.now;
    const csrfCfg = cfg.csrf !== null && cfg.csrf !== undefined ? cfg.csrf : NO_CSRF;
    const watched = new Map(); // rule id or family -> scope, from modules that know where their rules run

    function scopeOf(id) {
      const family = familyOf(id);
      const told = watched.get(id) || watched.get(family);
      if (told !== undefined) return told;
      if (catalog !== null) {
        const e = catalog.lookup(id);
        if (e !== null && (e.scope === 'auth' || e.scope === 'graphql' || e.scope === 'llm')) return e.scope;
      }
      return FAMILY_SCOPE[family] || 'all';
    }

    const store = new L.LearnStore({
      dir: settings.dir, readOnly: settings.readOnly, now: clock, policy, version: VERSION,
      // Only a secret the deployment set: the one ironwall makes up for a process that has none
      // changes at every restart, and a store signed with it could never be read again. Without
      // it the store signs with a key of its own, kept next to its files.
      secret: cfg.secretFromUser === true ? cfg.secret : null,
      promoteAfter: settings.promoteAfter, promoteRequests: settings.promoteRequests, demoteAfter: settings.demoteAfter, demoteWindow: settings.demoteWindow,
      newClientMs: settings.newClientMs, minEvidence: settings.minEvidence, routeRequests: settings.routeRequests, maxRoutes: settings.maxRoutes, maxFields: settings.maxFields,
      warn: (key, message) => guard._warnOnce('learn:' + key, message),
      log: (event) => guard._log(event),
      emit: (name, payload) => guard.emit(name, payload),
      // What the other modules asked at startup; this module's own questions are derived afresh every time.
      startup: () => (guard._startup === undefined ? [] : guard._startup.decisions.filter((d) => d.module !== 'learn')),
      scopeOf,
      // A check the package enforced before rules were declared is not new when its declaration first shows up.
      longStanding: (id) => { const e = catalog === null ? null : catalog.lookup(id); return e !== null && e.id === id; }
    });
    for (const [id, answer] of settings.decided) store.closed.set(id, answer);

    // ---- a reviewed file the options asked for ---------------------------------------------------------------
    let applied = null;
    if (settings.learned !== null) {
      const m = settings.learned.merged;
      // configure() added the routes; the per-route limiters are indexed like them.
      if (Array.isArray(guard.routeLimiters)) while (guard.routeLimiters.length < cfg.routes.length) guard.routeLimiters.push(null);
      for (const o of m.origins) {
        if (cfg.csrf !== null && cfg.csrf !== undefined) cfg.csrf.origins.add(o);
        if (guard._wsOrigins !== undefined) guard._wsOrigins.origins.add(o);
      }
      const mine = new Set(Object.keys(cfg.ruleModes || {}).map((k) => k.toLowerCase()));
      let modes = 0;
      for (const [id, state] of m.modes) {
        if (mine.has(id)) continue; // the options say it themselves
        policy.overrides.set(id, state);
        modes++;
      }
      if (modes !== 0) policy._cache.clear();
      for (const [id, answer] of m.decided) store.closed.set(id, answer);
      applied = { file: settings.learnedFile, routes: m.routes.length, origins: m.origins.length, modes, decided: m.decided.length };
    }

    /** Bring what was remembered about routes in line with what the options say now. */
    function refreshDeclared() {
      for (const r of store.routes.values()) {
        if (r.facets !== null) {
          const origins = r.facets.get('origin');
          if (origins !== undefined) {
            for (const o of origins.keys()) {
              const host = o.slice(o.indexOf('://') + 3);
              const bare = host.charCodeAt(0) === 91 ? host : host.split(':')[0];
              if (csrfCfg.origins.has(o) || (csrfCfg.hostMatch !== null && csrfCfg.hostMatch(bare))) origins.delete(o);
            }
          }
        }
        if (r.method === '' || r.method === 'WS') continue;
        const sample = r.path.split('/').map((seg) => SAMPLE[seg] || seg).join('/');
        let tierSet = false;
        let pub;
        for (let i = 0; i < cfg.routes.length; i++) {
          const route = cfg.routes[i];
          if (route.methods !== undefined && !route.methods.has(r.method)) continue;
          let hit = false;
          try { hit = route.match(sample, sample) === true; } catch (_) { hit = false; }
          if (!hit) continue;
          tierSet = route.tier !== undefined;
          pub = route.public;
          if (tierSet) r.tier = route.tier;
          break;
        }
        r.tierSet = tierSet;
        r.pub = pub;
      }
    }

    function boot() {
      if (store.booted) return;
      store.boot(clock());
      refreshDeclared();
    }
    // The other modules register their rules after this one is created and before anything else runs.
    queueMicrotask(() => { try { boot(); } catch (e) { guard._internalError(e, 'learn:boot'); } });

    function clientOf(ctx) {
      return ctx.limited || ctx.req === null ? ctx.ipKey : R.clientKey(guard, ctx);
    }

    /**
     * The account the application says sent this request, as a key the store accepts as
     * evidence, or '' when nobody signed in. Everything a request carries by itself can be
     * rotated at no cost, so only what the application authenticated may hold a rule in learn
     * or bring one down out of guard.
     */
    function accountOf(ctx) {
      if (ctx.req === null) return '';
      const who = R.identity(guard, ctx);
      if (who !== null) return 'u:' + R.hmac(guard, 'learn-account\n' + who.user);
      // The identity may have been worked out before the application's own sign-in code ran.
      const user = ctx.req.user;
      if (user === undefined || user === null) return '';
      const id = typeof user === 'object' ? (user.id !== undefined ? user.id : (user._id !== undefined ? user._id : user.sub)) : user;
      return id === undefined || id === null ? '' : 'u:' + R.hmac(guard, 'learn-account\n' + String(id));
    }

    guard.on('unban', (e) => {
      try { if (e && typeof e.key === 'string') store.unblocked(e.key, clock()); } catch (err) { guard._internalError(err, 'learn:unban'); }
    });

    const S = { key: '', weight: 1, status: 0, cred: false, ident: false, write: false, tier: '', tierSet: false, pub: undefined, auth: false, llm: false, graphql: false };

    const inst = {
      store,

      start(report) {
        boot();
        const now = clock();
        if (store.persist) report.add({ module: 'learn', level: 'ok', check: 'learn.store', detail: 'what is learned is kept in ' + store.dir + (store.loaded ? ' (continued from the last run)' : '') });
        else if (settings.readOnly) report.add({ module: 'learn', level: 'info', check: 'learn.store', detail: store.loaded ? 'read from ' + store.dir + ', never written (learn.readOnly)' : 'nothing has been learned in ' + store.dir + ' yet (learn.readOnly)' });
        else if (settings.dir === null) report.add({ module: 'learn', level: 'info', check: 'learn.store', detail: 'what is learned is kept in memory only and starts again at every restart; rules new to a version cannot start in learn without it' });
        else report.add({ module: 'learn', level: 'warn', check: 'learn.store', detail: store.dir + ' cannot be written: what is learned is lost at restart' });
        if (applied !== null) report.add({ module: 'learn', level: 'ok', check: 'learn.applied', detail: applied.routes + ' routes, ' + applied.origins + ' origins, ' + applied.modes + ' rule modes from ' + applied.file });
        else if (settings.learnedFile !== '') report.add({ module: 'learn', level: 'info', check: 'learn.applied', detail: settings.learnedFile + ' does not exist yet; "ironwall apply" writes it' });
        store.evaluate(now);
        const learning = [];
        for (const rec of store.rules.values()) if (store.baseState(rec.id) === 'learn' && rec.since !== 0) learning.push(rec.id);
        if (learning.length !== 0) report.add({ module: 'learn', level: 'info', check: 'learn.rules', detail: learning.length + ' rule' + (learning.length === 1 ? ' is' : 's are') + ' learning: ' + learning.slice(0, 12).join(', ') + (learning.length > 12 ? ', ...' : '') });
        for (const d of store.decisions(now)) {
          if (d.module === 'learn') report.decision({ id: d.id, module: 'learn', question: d.question, suggestion: d.suggestion, evidence: d.evidence });
        }
      },

      /**
       * The body is kept for `done` (the field names of a form are only known here), and on a
       * route whose shape has settled it is compared with that shape.
       */
      body(ctx, data, kind) {
        if (kind === 'text') return null;
        ctx.learnBody = data;
        ctx.learnKind = kind;
        const r = store.routes.get(R.routeKey(ctx));
        if (r === undefined || r.state !== 'enforcing') return null;
        let obj = data;
        if (kind === 'form') {
          obj = typeof data === 'string' && data.length <= 16384 ? R.formObject(data) : null;
          ctx.learnBody = obj;
          ctx.learnKind = 'json'; // parsed already
        }
        if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) return null;
        const unknown = store.unknownFields(r, obj);
        if (unknown === '') return null;
        ctx.learnNew = true;
        return { id: 'learn.unknown-field', detail: unknown };
      },

      done(ctx, status) {
        if (!store.booted) boot();
        const req = ctx.req;
        const now = clock();
        const ckey = clientOf(ctx);
        const c = store.client(ckey, now);
        const account = accountOf(ctx);
        const ident = account !== '';
        const ok = status >= 200 && status < 400;
        const key = R.routeKey(ctx);

        // ---- rules in learn that would have acted on this request: did the client look legitimate? ------------
        // Only a caller the application signed in holds a rule back. An anonymous request that
        // was answered normally is something anybody can send, and one of those would keep a
        // rule in learn for the life of the deployment.
        const shadow = ctx.learnShadow;
        if (shadow !== undefined) {
          if (ident) {
            for (let i = 0; i < shadow.length; i += 2) if (store.clean(c, shadow[i + 1])) store.legitHit(shadow[i], account, key, now);
          }
        } else if (ok && ctx.learnFound !== true) c.ok++;
        // ---- rules in guard this client got past, and the application answered it normally ---------------------------
        const passed = ctx.learnGuard;
        if (passed !== undefined && ok && ident) {
          for (let i = 0; i < passed.length; i++) if (store.clean(c, passed[i])) store.witness(passed[i], account, now, 'guard-pass');
        }

        // ---- the route --------------------------------------------------------------------------------------------------
        if (status === 404) return; // nothing lives there
        const cred = carriesCredential(ctx);
        const route = ctx.route;
        const w = store.weigh(c, ident, now);
        S.key = key; S.weight = w; S.status = status; S.cred = cred; S.ident = ident;
        S.write = R.isStateChanging(req.method);
        S.tier = ctx.tier;
        S.tierSet = route !== null && route.tier !== undefined;
        S.pub = route !== null ? route.public : undefined;
        S.auth = ctx.isAuthRoute === true; S.llm = ctx.isLlm === true; S.graphql = ctx.isGraphql === true;
        const r = store.request(S, now);
        if (r === null) return;
        const h = req.headers;
        const origin = h.origin;
        if (typeof origin === 'string' && origin !== 'null' && origin.length <= 300) {
          const o = origin.toLowerCase();
          if (L.ORIGIN.test(o) && !originAllowed(o, ctx, csrfCfg)) {
            store.observeIn(r, 'origin', o, w, now);
            if (ok && (cred || ident)) store.observeIn(r, 'origin.ok', o, w, now);
          }
        }
        if (!ok) return; // what the application refused is not part of its shape
        const ct = h['content-type'];
        if (typeof ct === 'string' && ct.length !== 0 && ct.length <= 200) {
          const semi = ct.indexOf(';');
          store.observeIn(r, 'type', (semi === -1 ? ct : ct.slice(0, semi)).trim().toLowerCase(), w, now);
        }
        // Every request while the route is new, one in sixteen after that (the shape settles early), and every
        // request that brought something new.
        if (r.hits <= 256 || (r.hits & 15) === 0 || ctx.learnNew === true) {
          let data = ctx.bodyData;
          if (data === undefined && ctx.learnBody !== undefined) {
            data = ctx.learnKind === 'form' ? (typeof ctx.learnBody === 'string' && ctx.learnBody.length <= 16384 ? R.formObject(ctx.learnBody) : null) : ctx.learnBody;
          }
          // A settled shape grows only through clients that count fully, and not at all while it is enforced.
          const closed = r.state === 'enforcing' && (w < 1 || RANK[policy.stateFor('learn.unknown-field', ctx)] >= RANK.guard);
          if (data !== undefined && data !== null && typeof data === 'object' && !Array.isArray(data)) store.shape(r, 'body', data, w, closed);
          if (ctx.query !== '' && ctx.query.length <= 4096) store.shape(r, 'query', R.queryObject(ctx), w);
        }
      },

      event(event, ctx) {
        if (ctx === null || ctx === undefined) return;
        const id = event.reason;
        if (typeof id !== 'string') return;
        if (!store.booted) boot();
        ctx.learnFound = true;
        const now = clock();
        const ckey = clientOf(ctx);
        const c = store.client(ckey, now);
        const d = policy.describe(id);
        // Rules that need knowledge of the application say nothing against a client; the others do.
        store.finding(c, id, d === null || d.certainty !== 'app');
        if (store.baseState(id) === 'learn') {
          const rec = store.shadowHit(id, ckey, ctx.req !== null ? R.routeKey(ctx) : '', now);
          if (rec !== '') {
            if (ctx.learnShadow === undefined) ctx.learnShadow = [];
            if (ctx.learnShadow.length < 16) ctx.learnShadow.push(rec, id);
          }
        } else if (event.action === 'guard') {
          store.actHit(id, now);
          if (ctx.learnGuard === undefined) ctx.learnGuard = [];
          if (ctx.learnGuard.length < 8) ctx.learnGuard.push(id);
        } else if (event.action === 'block') {
          store.actHit(id, now);
          c.blockedBy = id;
          c.blockedAt = now;
        }
      },

      sweep() {
        if (!store.booted) boot();
        store.sweep(clock());
      },

      /** The firewall is closing: write what is left and leave the end-of-process write. */
      close() { store.close(); },

      api: {
        /** Counts, the rules the store watches and the moves it has made. */
        stats: () => { boot(); return Object.assign(store.stats(clock()), { applied }); },
        /** The open decisions, each with a suggested answer, its evidence, a stable id and an age. */
        decisions: () => { guard.startup(); boot(); return store.decisions(clock()); },
        /** The suggested answers as a plain options object. */
        proposal: () => { guard.startup(); boot(); return store.proposal(clock()); },
        /** Move a rule out of learn (or up to `state`). Returns true when it moved. */
        promote: (id, state) => { boot(); return store.promote(id, state, 'operator', clock(), false); },
        /** Undo a promotion, or move a rule one state down (or down to `state`). Returns true when it moved. */
        demote: (id, state) => { boot(); return store.demote(id, state, 'operator', clock(), false); },
        /** Tell the firewall a rule stopped a real user. `req` names the client; without it every call counts as another one. */
        reportFalsePositive: (id, req) => {
          boot();
          const ctx = req !== undefined && req !== null ? req[require('../guard').CTX] : undefined;
          return store.reportFalsePositive(id, ctx !== undefined && ctx !== null ? clientOf(ctx) : undefined, clock());
        },
        /** Run the promotion check now instead of at the next sweep. Returns the rules that moved. */
        evaluate: () => { boot(); return store.evaluate(clock()); },
        /** Write the store now. Returns false when persistence is off. */
        flush: () => store.flush(clock()),
        /** Write what is left and take the store out of the end-of-process write. */
        close: () => store.close(),

        // ---- for other modules ---------------------------------------------------------------------------------
        /** The route inventory: [{ key, method, path, tier, hits, firstSeen, lastSeen, state }], busiest first. */
        routes: () => store.routeList(),
        /** True once trusted clients have used the route often enough for it to count as known. Never throws. */
        knowsRoute: (key) => (typeof key === 'string' ? store.knowsRoute(key) : false),
        /** 'prose' | a JSON type | 'mixed' | '' for a field of a route; where: 'body' | 'query'. */
        fieldKind: (route, where, name) => store.fieldKind(route, where, name),
        /** What an observation from this request's client counts: 1, or 0.1 for a new anonymous or flagged client. */
        weight: (ctx) => {
          const now = clock();
          const known = (ctx.identity !== undefined && ctx.identity !== null) || (ctx.req !== null && ctx.req.user !== undefined && ctx.req.user !== null);
          return store.trust(store.client(clientOf(ctx), now), known, now);
        },
        /** Count a value under a route and a facet. `route` is a routeKey string or a request context (then weighted by trust). */
        observe: (route, facet, value, weight) => {
          if (route !== null && typeof route === 'object') return store.observe(R.routeKey(route), facet, value, weight === undefined ? inst.api.weight(route) : weight, clock());
          return store.observe(route, facet, value, weight, clock());
        },
        seen: (route, facet) => store.seen(route, facet),
        count: (route, facet, value) => store.count(route, facet, value),
        distinct: (route, facet) => store.distinct(route, facet),
        facet: (name) => store.facet(name),
        /** A small persisted tally: plain JSON data, never a secret. */
        get: (ns, key) => store.get(ns, key),
        set: (ns, key, value) => store.set(ns, key, value),
        /** Say which part of the traffic a rule or a family watches: all | write | auth | llm | graphql. */
        watch: (rule, scope) => {
          if (typeof rule !== 'string' || !SCOPES.includes(scope)) throw new TypeError('ironwall: learn.watch(rule, scope) needs a rule id and one of ' + SCOPES.join(', '));
          watched.set(rule.toLowerCase().replace(/\.\*$/, ''), scope);
        }
      }
    };
    return inst;
  }
};
