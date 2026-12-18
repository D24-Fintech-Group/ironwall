'use strict';

/**
 * API protection.
 *
 * An HTTP API has no forms, no pages and no people in front of it, so the usual signals are
 * missing: everything is JSON and every caller looks like a program. What is left is the
 * shape of a request and the pattern of a session, and both can be learned from the traffic
 * the application itself answers well.
 *
 * This module watches each endpoint until it knows what it takes, then reports anything
 * outside that: a field the route has never had, a value that changes type, an array or a
 * nesting far past anything real, a page size that asks for the whole table, a batch that
 * multiplies one request into a thousand, a caller walking object identifiers one by one,
 * and GraphQL served from a path nobody declared. Nothing here refuses a request on a guess:
 * everything that depends on knowing the application starts by recording only.
 */

const R = require('../core/request');
const shape = require('../api/shape');
const params = require('../api/params');
const access = require('../api/access');
const batch = require('../api/batch');
const version = require('../api/version');
const gql = require('../api/gql');

const JSON_TYPES = /^application\/(?:[\w.+-]{0,40}\+)?json$/;
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const MAX_DETAIL = 120;

/** What a sealed contract tolerates beyond what it has seen. */
const SLACK = { arrayFactor: 20, arrayFloor: 200, valueFactor: 8, valueFloor: 2048, depthSlack: 4, depthFloor: 8 };

function clip(text) {
  return text.length > MAX_DETAIL ? text.slice(0, MAX_DETAIL - 1) + '\u2026' : text;
}

function posInt(value, name, min, max) {
  if (typeof value !== 'number' || !Number.isFinite(value) || Math.floor(value) !== value || value < min || value > max) {
    throw new TypeError('ironwall: api.' + name + ' must be a whole number between ' + min + ' and ' + max);
  }
  return value;
}

function section(options, name, allowed) {
  const v = options[name];
  if (v === undefined) return {};
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new TypeError('ironwall: api.' + name + ' must be an object');
  for (const k of Object.keys(v)) if (!allowed.includes(k)) throw new TypeError('ironwall: unknown option "api.' + name + '.' + k + '"');
  return v;
}

/** Only a handful of words name an interactive console; the pattern runs for those paths only. */
function maybePlayground(pathLower) {
  if (pathLower.length > 64) return false;
  if (pathLower.indexOf('graph') === -1 && pathLower.indexOf('play') === -1 && pathLower.indexOf('altair') === -1 &&
    pathLower.indexOf('sandbox') === -1 && pathLower.indexOf('voyager') === -1) return false;
  return gql.PLAYGROUND.test(pathLower);
}

/** Does the path carry something that could be an object identifier? One pass, no allocation. */
function pathHasIdentifier(pathLower) {
  let run = 0;
  for (let i = 0; i < pathLower.length; i++) {
    const c = pathLower.charCodeAt(i);
    if (c >= 48 && c <= 57) return true;
    if (c === 47) run = 0;
    else if (++run > 20) return true;
  }
  return false;
}

module.exports = {
  name: 'api',

  rules: [
    { id: 'api.unexpected-field', title: 'a field this endpoint has never accepted', spec: 'API-01', certainty: 'app', category: 'api', weight: 15, status: 0, strikes: 0 },
    { id: 'api.type-change', title: 'a field arrived as a different type than the endpoint takes', spec: 'API-01', certainty: 'app', category: 'api', weight: 20, status: 0, strikes: 0 },
    { id: 'api.array-explosion', title: 'an array far longer than this endpoint has ever been sent', spec: 'API-01', certainty: 'strong', category: 'dos', weight: 35, status: 0, strikes: 0 },
    { id: 'api.deep-nesting', title: 'a body nested far deeper than this endpoint has ever been sent', spec: 'API-01', certainty: 'strong', category: 'dos', weight: 35, status: 0, strikes: 0 },
    { id: 'api.oversized-value', title: 'a value far longer than this endpoint has ever been sent', spec: 'API-01', certainty: 'app', category: 'api', weight: 15, status: 0, strikes: 0 },
    { id: 'api.unexpected-method', title: 'a method this endpoint has never answered', spec: 'API-01', certainty: 'app', category: 'api', weight: 15, status: 0, strikes: 0 },
    { id: 'api.content-type', title: 'a body in a type this endpoint never takes', spec: 'API-01', certainty: 'strong', category: 'api', weight: 30, status: 0, strikes: 0 },
    { id: 'api.accept-mismatch', title: 'a JSON endpoint asked for an HTML answer', spec: 'API-01', certainty: 'app', category: 'api', weight: 10, status: 0, strikes: 0 },
    { id: 'api.mass-assignment', title: 'a request setting a parameter that decides what the caller is', spec: 'API-01', certainty: 'app', category: 'authorization', weight: 20, status: 0, strikes: 0 },
    { id: 'api.status-anomaly', title: 'a caller making an endpoint answer in ways it never does', spec: 'API-02', certainty: 'app', category: 'recon', weight: 20, status: 0, strikes: 0 },
    { id: 'api.error-burst', title: 'a caller collecting refusals across the API', spec: 'API-02', certainty: 'app', category: 'recon', weight: 20, status: 0, strikes: 0 },
    { id: 'api.page-size', title: 'a page size beyond anything an interface asks for', spec: 'API-03', certainty: 'strong', category: 'exfiltration', weight: 35, status: 0, strikes: 0 },
    { id: 'api.page-size-learned', title: 'a page size far beyond what this endpoint serves', spec: 'API-03', certainty: 'app', category: 'exfiltration', weight: 15, status: 0, strikes: 0 },
    { id: 'api.deep-offset', title: 'paging into a collection far past where a person browses', spec: 'API-03', certainty: 'strong', category: 'exfiltration', weight: 30, status: 0, strikes: 0 },
    // A quota, not a judgement: the answer is a cool-down with Retry-After, like every other limit.
    { id: 'api.bulk-extraction', title: 'one caller paging out more rows than a session needs', spec: 'API-03', certainty: 'strong', state: 'block', category: 'exfiltration', weight: 40, status: 429, strikes: 0 },
    { id: 'api.graphql-endpoint', title: 'GraphQL served from a path the configuration never named', spec: ['API-04', 'SIG-29'], certainty: 'app', category: 'api', weight: 10, status: 0, strikes: 0 },
    { id: 'api.graphql-limit', title: 'a GraphQL query past the depth, alias, field or cost limit', spec: ['API-04', 'SIG-29'], certainty: 'strong', category: 'dos', weight: 40, status: 0, strikes: 0 },
    { id: 'api.graphql-page-size', title: 'a GraphQL list argument asking for the whole table', spec: ['API-03', 'API-04'], certainty: 'strong', category: 'exfiltration', weight: 35, status: 0, strikes: 0 },
    { id: 'api.graphql-introspection', title: 'a schema introspection query on an undeclared endpoint', spec: ['API-04', 'SIG-29'], certainty: 'app', category: 'recon', weight: 20, status: 0, strikes: 0 },
    { id: 'api.graphql-batch', title: 'more GraphQL operations in one request than the limit allows', spec: ['API-04', 'API-17'], certainty: 'strong', category: 'dos', weight: 40, status: 0, strikes: 0 },
    { id: 'api.playground', title: 'an interactive GraphQL console answering in production', spec: 'API-15', certainty: 'app', category: 'exposure', weight: 20, status: 0, strikes: 0 },
    { id: 'api.batch-too-large', title: 'more items in one batch than this endpoint has ever taken', spec: 'API-17', certainty: 'app', category: 'api', weight: 15, status: 0, strikes: 0 },
    { id: 'api.batch-item-budget', title: 'batching used to multiply one request into many', spec: 'API-17', certainty: 'strong', state: 'block', category: 'dos', weight: 40, status: 429, strikes: 0 },
    { id: 'api.batch-item-denied', title: 'the application refused an item inside a batch', spec: 'API-17', certainty: 'confirmed', category: 'authorization', weight: 100, status: 403, strikes: 0 },
    { id: 'api.id-enumeration', title: 'one caller asking for many objects that are not theirs', spec: 'API-02', certainty: 'strong', category: 'recon', weight: 40, status: 0, strikes: 0 },
    { id: 'api.sequential-scan', title: 'one caller walking object identifiers one after another', spec: 'API-02', certainty: 'strong', category: 'recon', weight: 40, status: 0, strikes: 0 },
    { id: 'api.version-sibling', title: 'an older API version reached without the controls its sibling has', spec: 'API-12', certainty: 'app', category: 'policy', weight: 15, status: 0, strikes: 0 }
  ],

  /**
   * @param {object|undefined} options what the application passed under `api`
   * @param {object} cfg resolved configuration
   */
  configure(options, cfg) {
    const o = options === undefined ? {} : options;
    if (o === null || typeof o !== 'object' || Array.isArray(o)) throw new TypeError('ironwall: api must be an object or false');
    const allowed = ['learn', 'maxPageSize', 'maxOffset', 'bulk', 'batch', 'enumeration', 'graphql', 'versions'];
    for (const k of Object.keys(o)) if (!allowed.includes(k)) throw new TypeError('ironwall: unknown option "api.' + k + '"');

    const learn = section(o, 'learn', ['samples', 'spanMs', 'maxRoutes']);
    const bulk = section(o, 'bulk', ['rows', 'windowMs']);
    const b = section(o, 'batch', ['maxItems', 'itemsPerMinute', 'authorize']);
    const en = section(o, 'enumeration', ['windowMs', 'distinct', 'misses', 'run', 'errors']);
    const g = section(o, 'graphql', ['maxListSize']);
    if (b.authorize !== undefined && b.authorize !== null && typeof b.authorize !== 'function') {
      throw new TypeError('ironwall: api.batch.authorize must be a function');
    }
    if (o.versions !== undefined && typeof o.versions !== 'boolean') throw new TypeError('ironwall: api.versions must be true or false');

    return {
      learn: {
        samples: learn.samples === undefined ? 100 : posInt(learn.samples, 'learn.samples', 1, 1e6),
        spanMs: learn.spanMs === undefined ? 600000 : posInt(learn.spanMs, 'learn.spanMs', 0, 86400000),
        maxRoutes: learn.maxRoutes === undefined ? 2000 : posInt(learn.maxRoutes, 'learn.maxRoutes', 16, 100000)
      },
      maxPageSize: o.maxPageSize === undefined ? 1000 : posInt(o.maxPageSize, 'maxPageSize', 1, 1e9),
      maxOffset: o.maxOffset === undefined ? 100000 : posInt(o.maxOffset, 'maxOffset', 1, 1e12),
      bulk: {
        rows: bulk.rows === undefined ? 50000 : posInt(bulk.rows, 'bulk.rows', 100, 1e9),
        windowMs: bulk.windowMs === undefined ? 300000 : posInt(bulk.windowMs, 'bulk.windowMs', 1000, 86400000)
      },
      batch: {
        maxItems: b.maxItems === undefined ? 100 : posInt(b.maxItems, 'batch.maxItems', 1, 100000),
        itemsPerMinute: b.itemsPerMinute === undefined ? 1000 : posInt(b.itemsPerMinute, 'batch.itemsPerMinute', 1, 1e7),
        authorize: b.authorize === undefined || b.authorize === null ? null : b.authorize
      },
      enumeration: {
        windowMs: en.windowMs === undefined ? 60000 : posInt(en.windowMs, 'enumeration.windowMs', 1000, 3600000),
        distinct: en.distinct === undefined ? 40 : posInt(en.distinct, 'enumeration.distinct', 3, 100000),
        misses: en.misses === undefined ? 10 : posInt(en.misses, 'enumeration.misses', 1, 100000),
        run: en.run === undefined ? 20 : posInt(en.run, 'enumeration.run', 3, 100000),
        errors: en.errors === undefined ? 25 : posInt(en.errors, 'enumeration.errors', 3, 100000),
        maxKeys: 20000
      },
      graphqlMaxListSize: g.maxListSize === undefined ? 1000 : posInt(g.maxListSize, 'graphql.maxListSize', 1, 1e9),
      versions: o.versions !== false,
      strict: cfg.strict === true
    };
  },

  create(guard, settings) {
    return new Api(guard, settings);
  }
};

class Api {
  constructor(guard, settings) {
    this.guard = guard;
    this.s = settings;
    this.contracts = new shape.Contracts(settings.learn);
    this.bulk = new params.BulkBudget(settings.bulk.windowMs, 20000);
    this.items = new batch.ItemBudget(60000, 20000);
    this.tracker = new access.AccessTracker(settings.enumeration);
    this.versions = new version.VersionMap(500);
    this.groups = new Map();
    /** Paths that answered a GraphQL request although nothing declared them as GraphQL. */
    this.graphqlPaths = new Map();
    /** Paths that answered with an interactive console. */
    this.playgrounds = new Map();
    /** Version siblings already reported, so one old route is one event, not one per request. */
    this.reportedVersions = new Set();
    /** Routes a request has tried to set an identity parameter on: route -> Set of names. */
    this.massSeen = new Map();
    this.production = process.env.NODE_ENV === 'production';
    this.counters = { contracts: 0, sealed: 0, findings: 0 };
    this.gqlLimits = gql.limits(guard.cfg.graphql, settings);
    // Introspection on an endpoint nobody declared is recon when the process is in production.
    this.gqlDetect = Object.assign({}, this.gqlLimits, { introspection: false });
  }

  // ---- startup -------------------------------------------------------------------------------

  start(report) {
    const cfg = this.guard.cfg;
    if (this.s.versions) this.groups = version.groups(cfg.routes);
    report.add({
      module: 'api',
      level: 'ok',
      check: 'request contracts',
      detail: 'endpoints are learned from answers the application gave; a route is held to its shape after ' +
        this.s.learn.samples + ' clean requests over ' + Math.round(this.s.learn.spanMs / 1000) + ' s'
    });
    report.add({
      module: 'api',
      level: 'ok',
      check: 'collection limits',
      detail: 'page size ' + this.s.maxPageSize + ', offset ' + this.s.maxOffset + ', ' + this.s.bulk.rows +
        ' rows per caller per ' + Math.round(this.s.bulk.windowMs / 1000) + ' s, ' + this.s.batch.itemsPerMinute + ' batch items per minute'
    });
    if (this.production) {
      this.guard.policy.move('api.graphql-introspection', 'block', 'schema introspection on an undeclared endpoint, in production');
      if (this.s.strict) this.guard.policy.move('api.playground', 'block', 'strict mode: an interactive console is not served in production');
    }
    report.decision({
      id: 'api.mass-assignment',
      module: 'api',
      question: 'Which parameters may a caller set on itself? Fields like role, isAdmin, balance, verified, owner and tenant are recorded wherever a request carries them.',
      suggestion: 'Read wall.api.report().massAssignment, then set api rules modes to "block" for the routes where no caller may send them: rules: { modes: { "api.mass-assignment": "block" } }.',
      evidence: 'the firewall cannot tell an administrator setting a role from a customer setting their own'
    });
    for (const [base, g] of this.groups) {
      if (g.declared.size < 2) continue;
      const without = [];
      for (const [label, tier] of g.declared) if (tier === '' || tier !== g.tier) without.push(label);
      if (without.length === 0 || g.tier === '') continue;
      report.decision({
        id: 'api.version-sibling:' + base,
        module: 'api',
        question: 'Route ' + base + ' is declared at tier "' + g.tier + '" for one version, but ' + without.join(', ') + ' is not. Should the older version still be reachable?',
        suggestion: 'Either retire ' + without.join(', ') + ' or declare it with the same tier and rules as ' + g.strictestPattern + '.',
        evidence: 'requests to the older version are held to the strictest sibling tier until then'
      });
    }
  }

  // ---- before anything is counted -------------------------------------------------------------

  pre(ctx) {
    if (this.groups.size === 0 || ctx.upgrade) return null;
    if (ctx.pathLower.indexOf('/v') === -1) return null;
    const v = version.fromPath(ctx.pathLower);
    if (v === null) return null;
    const g = this.groups.get(v.base);
    if (g === undefined || g.tier === '') return null;
    const declared = g.declared.get(v.label);
    if (declared === g.tier) return null;
    // An older version of a route that someone wrote a stricter policy for is held to that policy.
    const before = ctx.tier;
    ctx.tier = version.stricter(ctx.tier, g.tier);
    ctx.apiVersionTier = ctx.tier;
    const key = v.base + '|' + v.label;
    if (this.reportedVersions.has(key)) return null;
    if (this.reportedVersions.size < 500) this.reportedVersions.add(key);
    return {
      id: 'api.version-sibling',
      detail: clip(v.label + ' of ' + v.base + ' has no policy of its own; held to tier ' + ctx.tier + ' (was ' + before + ')'),
      status: 0,
      strikes: 0
    };
  }

  // ---- head ------------------------------------------------------------------------------------

  head(ctx) {
    if (ctx.upgrade || ctx.req === null) return null;
    const headers = ctx.req.headers;
    const hasQuery = ctx.query.length !== 0;
    const declaresBody = headers['content-type'] !== undefined || headers['content-length'] !== undefined || headers['transfer-encoding'] !== undefined;
    const pathLower = ctx.pathLower;
    const playground = maybePlayground(pathLower) || (ctx.isGraphql && ctx.req.method === 'GET');
    // Nothing is asked for, nothing is sent, no object is named and nobody has been refused: not ours.
    if (!hasQuery && !declaresBody && !playground && !pathHasIdentifier(pathLower) && this.tracker.callers.size === 0) return null;

    const now = ctx.now;
    const query = hasQuery ? R.queryObject(ctx) : null;
    const key = R.routeKey(ctx);
    const contract = this.contracts.get(key);

    if (playground) {
      const f = this._playground(ctx, pathLower);
      if (f !== null) return f;
    }
    if (declaresBody && contract !== null && contract.sealed) {
      const f = this._contentType(ctx, headers, contract);
      if (f !== null) return f;
    }
    if (contract !== null && contract.sealed && !contract.methods.has(ctx.req.method)) {
      return { id: 'api.unexpected-method', detail: clip(ctx.req.method + ' ' + key.slice(key.indexOf(' ') + 1) + ' has only ever answered ' + [...contract.methods].join(', ')), status: 0, strikes: 0 };
    }
    if (query !== null) {
      const f = this._pagination(ctx, query, contract, now);
      if (f !== null) return f;
    }
    const f2 = this._objects(ctx, query, key, now);
    if (f2 !== null) return f2;
    if (query !== null && contract !== null && contract.sealed && ctx.req.method === 'GET') {
      const summary = shape.summarise(query);
      ctx.apiQuery = summary;
      const bad = shape.compare(contract, summary, SLACK);
      if (bad !== null) return { id: bad.rule, detail: clip('query: ' + bad.detail), status: 0, strikes: 0 };
      const mass = this._mass(ctx, summary, contract, 'query');
      if (mass !== null) return mass;
    }
    return this._callerState(ctx, now);
  }

  /** An interactive console is a schema browser and a query runner for anyone who finds it. */
  _playground(ctx, pathLower) {
    const known = this.playgrounds.get(pathLower);
    if (known !== undefined && known.confirmed) {
      return { id: 'api.playground', detail: clip('an interactive GraphQL console answers at ' + pathLower), status: 0, strikes: 0 };
    }
    if (known === undefined && gql.PLAYGROUND.test(pathLower) && this.playgrounds.size < 64) {
      this.playgrounds.set(pathLower, { confirmed: false, at: ctx.now });
    }
    if (ctx.res !== null && (maybePlayground(pathLower) || (ctx.isGraphql && ctx.req.method === 'GET' && R.wantsHtml(ctx)))) {
      ctx.apiPlayground = pathLower;
    }
    return null;
  }

  /** A JSON endpoint that suddenly takes a form or plain text is being used as a form. */
  _contentType(ctx, headers, contract) {
    if (contract.bodies === 0 || contract.types.size === 0) return null;
    let jsonOnly = true;
    for (const t of contract.types) if (!JSON_TYPES.test(t)) { jsonOnly = false; break; }
    if (!jsonOnly) return null;
    const raw = headers['content-type'];
    const type = typeof raw === 'string' ? raw.split(';')[0].trim().toLowerCase() : '';
    const hasBody = headers['content-length'] !== undefined && headers['content-length'] !== '0';
    if (type !== '' && JSON_TYPES.test(type)) {
      const accept = headers.accept;
      if (typeof accept === 'string' && accept.length < 200 && accept.indexOf('text/html') !== -1 && accept.indexOf('json') === -1) {
        return { id: 'api.accept-mismatch', detail: clip('a JSON endpoint was asked for ' + accept.slice(0, 40)), status: 0, strikes: 0 };
      }
      return null;
    }
    if (type === '' && !hasBody && headers['transfer-encoding'] === undefined) return null;
    return {
      id: 'api.content-type',
      detail: clip('body sent as "' + (type === '' ? '(none)' : type.slice(0, 50)) + '" to an endpoint that only takes JSON'),
      status: 0,
      strikes: 0
    };
  }

  /** How much of a collection one request asks for, and how much the caller has taken. */
  _pagination(ctx, query, contract, now) {
    const p = params.pagination(query);
    if (p.size === 0 && p.offset === 0) return null;
    ctx.apiPage = p.size;
    if (p.size > this.s.maxPageSize) {
      return { id: 'api.page-size', detail: clip(p.sizeName + '=' + p.size + ' asks for more rows than any interface shows (limit ' + this.s.maxPageSize + ')'), status: 0, strikes: 0 };
    }
    if (p.offset > this.s.maxOffset) {
      return { id: 'api.deep-offset', detail: clip(p.offsetName + ' reaches row ' + p.offset + ', past the limit of ' + this.s.maxOffset), status: 0, strikes: 0 };
    }
    if (p.size > 0) {
      const key = this._caller(ctx) + '|' + R.routeKey(ctx);
      const rows = this.bulk.add(key, p.size, now);
      if (rows > this.s.bulk.rows) {
        return {
          id: 'api.bulk-extraction',
          detail: clip(rows + ' rows asked for from one endpoint in ' + Math.round(this.s.bulk.windowMs / 1000) + ' s'),
          status: 429,
          strikes: 0,
          retryAfter: this.bulk.resetMs(key, now)
        };
      }
    }
    if (contract !== null && contract.sealed && contract.page > 0 && p.size > Math.max(contract.page * 4, 100)) {
      return { id: 'api.page-size-learned', detail: clip(p.sizeName + '=' + p.size + '; this endpoint has never served more than ' + contract.page), status: 0, strikes: 0 };
    }
    return null;
  }

  /** Which objects a caller is asking for, and whether it is walking through them. */
  _objects(ctx, query, key, now) {
    const id = access.objectId(ctx.pathDecoded, query);
    if (id === null) return null;
    const caller = this._caller(ctx);
    const seen = this.tracker.touch(caller, key, id, now);
    const o = this.s.enumeration;
    if (seen.entry !== undefined && seen.entry.reported !== 0 && now - seen.entry.reported < o.windowMs) return null;
    if (seen.run >= o.run) {
      if (seen.entry !== undefined) seen.entry.reported = now;
      return { id: 'api.sequential-scan', detail: clip(seen.run + ' identifiers in a row on ' + key + ' from one caller'), status: 0, strikes: 0 };
    }
    if (seen.distinct >= o.distinct && seen.misses >= o.misses) {
      if (seen.entry !== undefined) seen.entry.reported = now;
      return { id: 'api.id-enumeration', detail: clip(seen.distinct + ' objects asked for on ' + key + ', ' + seen.misses + ' of them refused or missing'), status: 0, strikes: 0 };
    }
    return null;
  }

  /** What the application has been answering this caller. Only status codes are used. */
  _callerState(ctx, now) {
    if (this.tracker.callers.size === 0) return null;
    const c = this.tracker.caller(this._caller(ctx), now);
    if (c === null) return null;
    const o = this.s.enumeration;
    if (c.reported !== 0 && now - c.reported < o.windowMs) return null;
    if (c.anomalies >= 3) {
      c.reported = now;
      return { id: 'api.status-anomaly', detail: clip(c.anomalies + ' answers this caller drew that these endpoints never give'), status: 0, strikes: 0 };
    }
    if (c.errors >= o.errors) {
      c.reported = now;
      return { id: 'api.error-burst', detail: clip(c.errors + ' refusals in ' + Math.round(o.windowMs / 1000) + ' s, ' + c.misses + ' of them not-found or not-yours'), status: 0, strikes: 0 };
    }
    return null;
  }

  // ---- body --------------------------------------------------------------------------------------

  body(ctx, data, kind) {
    if (ctx.upgrade) return null;
    if (kind === 'text') return this._graphqlText(ctx, data);
    const obj = R.bodyObject(data, kind);
    if (obj === null) {
      if (!Array.isArray(data)) return null;
    }
    const now = ctx.now;
    if (gql.looksGraphql(data)) {
      const f = this._graphql(ctx, data, now);
      if (f !== null) return f;
    }
    const f2 = this._batch(ctx, data, now);
    if (f2 !== null) return f2;
    if (obj === null) return null;
    const summary = shape.summarise(obj);
    ctx.apiBody = summary;
    const contract = this.contracts.get(R.routeKey(ctx));
    const mass = this._mass(ctx, summary, contract, 'body');
    if (mass !== null) return mass;
    if (contract === null || !contract.sealed) return null;
    const bad = shape.compare(contract, summary, SLACK);
    if (bad === null) return null;
    return { id: bad.rule, detail: clip(bad.detail), status: 0, strikes: 0 };
  }

  /** application/graphql sends the document as the body itself. */
  _graphqlText(ctx, text) {
    if (typeof text !== 'string' || text.length === 0) return null;
    const type = ctx.req.headers['content-type'];
    if (typeof type !== 'string' || type.indexOf('graphql') === -1) return null;
    return this._graphql(ctx, { query: text }, ctx.now);
  }

  /**
   * GraphQL limits for every endpoint, declared or not. On a declared endpoint the built-in
   * analyser has already run and refused what it refuses; what is left here is the list-size
   * cap and the per-item accounting of a batch.
   */
  _graphql(ctx, data, now) {
    const declared = ctx.isGraphql;
    const path = ctx.pathLower;
    let found = null;
    if (!declared) {
      const known = this.graphqlPaths.get(path);
      if (known === undefined) {
        if (this.graphqlPaths.size < 128) this.graphqlPaths.set(path, { seen: 1, at: now });
        found = { id: 'api.graphql-endpoint', detail: clip('a GraphQL document was accepted at ' + path + ', which the configuration does not name'), status: 0, strikes: 0 };
      } else { known.seen++; known.at = now; }
    }
    const r = gql.inspect(data, declared ? this.gqlLimits : this.gqlDetect);
    // A path the configuration never named may be an endpoint this module found, or an ordinary
    // route that happens to carry a GraphQL-looking document. Limits are enforced where the team
    // said GraphQL lives; everywhere else the finding is recorded and the endpoint reported, so
    // nothing an application already serves starts being refused by a guess.
    const say = (finding) => {
      if (declared || finding === null) return finding;
      this.guard.policy.note(ctx, finding.id, finding.detail);
      return found;
    };
    if (r.reason === 'graphql.introspection') {
      return say({ id: 'api.graphql-introspection', detail: clip('a schema introspection query at ' + path), status: 0, strikes: this.production ? 2 : 0 });
    }
    if (r.reason === 'graphql.list-too-large') {
      return say({ id: 'api.graphql-page-size', detail: clip('a list argument above ' + this.s.graphqlMaxListSize + ' at ' + path), status: 0, strikes: 0 });
    }
    if (r.reason === 'graphql.batch-too-large') {
      return say({ id: 'api.graphql-batch', detail: clip(r.detail), status: 0, strikes: 0 });
    }
    if (r.reason !== '') {
      return say({ id: 'api.graphql-limit', detail: clip(r.reason.slice(8) + (r.detail === '' ? '' : ', ' + r.detail) + ' at ' + path), status: 0, strikes: 0 });
    }
    if (r.items > 1) {
      const over = this._items(ctx, r.items, now);
      if (over !== null) return over;
    }
    return found;
  }

  /** Every item of a batch counts as a request, and the application may judge each one. */
  _batch(ctx, data, now) {
    const b = batch.detect(data);
    if (b === null) return null;
    ctx.apiBatch = b.items;
    const limit = this.s.batch;
    if (limit.authorize !== null && b.list !== null) {
      for (let i = 0; i < b.list.length && i < 1000; i++) {
        let ok = true;
        try { ok = limit.authorize(b.list[i], ctx) !== false; } catch (e) { this.guard._internalError(e, 'api.batch.authorize'); }
        if (!ok) return { id: 'api.batch-item-denied', detail: clip('item ' + (i + 1) + ' of ' + b.items + ' in a ' + b.kind + ' batch was refused by the application'), status: 403, strikes: 0 };
      }
    }
    if (b.kind !== 'graphql') {
      const over = this._items(ctx, b.items, now);
      if (over !== null) return over;
    }
    const contract = this.contracts.get(R.routeKey(ctx));
    const seen = contract === null ? 0 : contract.batch;
    if (b.items > Math.max(seen * 4, limit.maxItems)) {
      return { id: 'api.batch-too-large', detail: clip(b.items + ' items in one ' + b.kind + ' batch; this endpoint has taken at most ' + seen), status: 0, strikes: 0 };
    }
    return null;
  }

  _items(ctx, items, now) {
    const caller = this._caller(ctx);
    const total = this.items.add(caller, items, now);
    if (total <= this.s.batch.itemsPerMinute) return null;
    return {
      id: 'api.batch-item-budget',
      detail: clip(total + ' batched operations from one caller in a minute, the limit is ' + this.s.batch.itemsPerMinute),
      status: 429,
      strikes: 0,
      retryAfter: this.items.resetMs(caller, now)
    };
  }

  /** A request that sets what the caller is, rather than what the caller owns. */
  _mass(ctx, summary, contract, where) {
    if (summary.mass.length === 0) return null;
    if (!R.isStateChanging(ctx.req.method) && where === 'body') return null;
    const names = [];
    for (let i = 0; i < summary.mass.length && names.length < 4; i++) {
      const name = summary.mass[i];
      if (contract !== null && contract.sealed) {
        // A route that has always taken this field takes it from this caller too.
        let known = false;
        for (const path of contract.paths.keys()) {
          if (path === name || path.endsWith('.' + name)) { known = true; break; }
        }
        if (known) continue;
      }
      names.push(name);
    }
    if (names.length === 0) return null;
    const route = R.routeKey(ctx);
    let seen = this.massSeen.get(route);
    if (seen === undefined && this.massSeen.size < 200) { seen = new Set(); this.massSeen.set(route, seen); }
    if (seen !== undefined) for (const n of names) if (seen.size < 16) seen.add(n);
    return { id: 'api.mass-assignment', detail: clip(where + ' sets ' + names.join(', ') + ' on ' + route), status: 0, strikes: 0 };
  }

  // ---- after the answer ---------------------------------------------------------------------------

  response(ctx, res, status) {
    if (ctx.apiPlayground === undefined || status >= 400) return;
    const type = res.getHeader === undefined ? '' : String(res.getHeader('content-type') || '');
    if (type.indexOf('text/html') === -1) return;
    const entry = this.playgrounds.get(ctx.apiPlayground);
    if (entry !== undefined) { entry.confirmed = true; entry.at = ctx.now; return; }
    if (this.playgrounds.size < 64) this.playgrounds.set(ctx.apiPlayground, { confirmed: true, at: ctx.now });
  }

  done(ctx, status) {
    if (ctx.upgrade || ctx.req === null) return;
    const now = Date.now();
    const key = R.routeKey(ctx);
    const contract = this.contracts.get(key);
    const unexpected = contract !== null && contract.sealed && status >= 500 && !contract.statuses.has(status);
    if (status >= 400 || unexpected) {
      this.tracker.answered(this._caller(ctx), status, unexpected, now);
      if (unexpected && contract !== null) contract.anomalies++;
    }
    if (this.s.versions) {
      const v = version.requested(ctx.pathLower, ctx.req.headers, ctx.queryMap === undefined ? null : ctx.queryMap);
      if (v !== null) this.versions.record(v.base, v.label, v.version, now);
    }
    // Only an answer the application was happy with says what the endpoint accepts.
    if (status >= 400 || ctx.refused === true || ctx.risk !== 0 || (ctx.signals !== null && ctx.signals.length !== 0)) return;
    let summary = ctx.apiBody;
    if (summary === undefined) {
      if (ctx.apiQuery !== undefined) summary = ctx.apiQuery;
      else if (ctx.query.length !== 0 && !R.isStateChanging(ctx.req.method)) summary = shape.summarise(R.queryObject(ctx));
      else summary = null;
    }
    const raw = ctx.req.headers['content-type'];
    const type = typeof raw === 'string' ? raw.split(';')[0].trim().toLowerCase() : '';
    const before = this.contracts.sealedCount;
    this.contracts.record(key, now, summary, ctx.req.method, type, status, {
      page: ctx.apiPage === undefined ? 0 : ctx.apiPage,
      batch: ctx.apiBatch === undefined ? 0 : ctx.apiBatch
    });
    if (this.contracts.sealedCount !== before) {
      this.guard.emit('api:contract-sealed', { route: key, samples: this.s.learn.samples });
    }
  }

  sweep(now) {
    this.contracts.sweep(now);
    this.bulk.sweep(now);
    this.items.sweep(now);
    this.tracker.sweep(now);
    const stale = now - 3600000;
    for (const [k, e] of this.graphqlPaths) if (e.at < stale) this.graphqlPaths.delete(k);
  }

  // ---- helpers -----------------------------------------------------------------------------------

  /**
   * Who the quotas in this module count.
   *
   * The address carries the count, because it is the part of a request a caller cannot pick.
   * A key made out of a header is no key at all: "Authorization: Bearer a0000001", then
   * "a0000002", and every budget here (rows per window, batched operations, identifiers
   * walked, refusals drawn) starts again at zero, while the rotation evicts the callers that
   * are real. The header only ever had to be there, never to be valid.
   *
   * An account the application authenticated is used where there is one: it is the narrower
   * key of the two, it follows one caller from address to address, and nobody can mint it.
   * The session the caller presents stands in only where there is no address to count under,
   * and never in place of one.
   */
  _caller(ctx) {
    if (ctx.apiCaller !== undefined) return ctx.apiCaller;
    const who = R.identity(this.guard, ctx);
    if (who !== null) ctx.apiCaller = 'u:' + who.user;
    else if (ctx.ipKey !== '' && ctx.ipKey !== 'unknown') ctx.apiCaller = ctx.ipKey;
    else {
      const s = R.session(this.guard, ctx);
      ctx.apiCaller = s !== '' ? 's:' + s : R.clientKey(this.guard, ctx);
    }
    return ctx.apiCaller;
  }

  get api() {
    const self = this;
    return {
      /** What the module has learned and found so far. */
      report() {
        const mass = [];
        for (const [route, names] of self.massSeen) mass.push({ route, parameters: [...names] });
        const routes = [];
        for (const [key, c] of self.contracts.map) {
          routes.push({ route: key, requests: c.seen, sealed: c.sealed, fields: c.paths.size, methods: [...c.methods], anomalies: c.anomalies });
        }
        const playgrounds = [];
        for (const [path, e] of self.playgrounds) if (e.confirmed) playgrounds.push(path);
        const graphqlPaths = [];
        for (const [path, e] of self.graphqlPaths) graphqlPaths.push({ path, requests: e.seen });
        return {
          routes: self.contracts.size,
          sealed: self.contracts.sealedCount,
          contracts: routes.slice(0, 200),
          graphqlPaths,
          playgrounds,
          versions: self.versions.toJSON(),
          massAssignment: mass
        };
      },
      /** The learned contract of one route, as "GET /users/:n". */
      contract(routeKey) {
        const c = self.contracts.get(routeKey);
        if (c === null) return null;
        const fields = [];
        for (const [path, info] of c.paths) fields.push({ field: path, types: shape.typeName(info.t), maxLength: info.len, maxItems: info.arr });
        return {
          route: routeKey, requests: c.seen, sealed: c.sealed, depth: c.depth,
          methods: [...c.methods], contentTypes: [...c.types], statuses: [...c.statuses],
          maxPageSize: c.page, maxBatch: c.batch, fields
        };
      },
      /** Every API version the deployment has answered, per route. */
      versions() { return self.versions.toJSON(); }
    };
  }
}
