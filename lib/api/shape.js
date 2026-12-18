'use strict';

/**
 * The shape an endpoint accepts, learned from traffic the application itself answered well.
 *
 * No specification file is needed: every request that a route answered with a success is a
 * statement about what that route takes. After enough such statements, spread over enough
 * time, the contract is sealed and anything outside it is reported: a field the route has
 * never seen, a value that changes type (the shape of injection and of mass assignment), an
 * array or a nesting far past anything real traffic has sent, a value far longer than any.
 *
 * Nothing here refuses a request by itself. It returns findings; the policy decides, and
 * every shape rule starts in the state that only records (lib/core/policy.js).
 */

const T_STRING = 1; const T_NUMBER = 2; const T_BOOL = 4; const T_NULL = 8; const T_OBJECT = 16; const T_ARRAY = 32;
const TYPE_NAMES = ['string', 'number', 'boolean', 'null', 'object', 'array'];

/** Walking a body costs what the body is worth: bounded in nodes, depth and names. */
const MAX_NODES = 4000;
const MAX_PATHS = 128;
const MAX_DEPTH = 32;
const PATH_CHARS = 64;

/**
 * Parameters that decide what a caller is allowed to be or to have. An application sets
 * them itself; a request that carries one is asking to be promoted (mass assignment).
 */
const MASS_KEYS = new Set([
  'role', 'roles', 'isadmin', 'admin', 'isstaff', 'staff', 'issuperuser', 'superuser',
  'balance', 'balances', 'credits', 'verified', 'isverified', 'emailverified', 'phoneverified',
  'owner', 'ownerid', 'userid', 'tenant', 'tenantid', 'orgid', 'organizationid',
  'permissions', 'privileges', 'scopes', 'isactive', 'approved', 'isapproved'
]);
// Names that are an identity claim only when the caller is not naming itself in a path.
const MASS_SOFT = new Set(['userid', 'ownerid', 'tenantid', 'orgid', 'organizationid']);

/** "is_admin", "isAdmin" and "IS-ADMIN" are the same parameter. */
function normalKey(name) {
  let out = '';
  for (let i = 0; i < name.length && i < 40; i++) {
    const c = name.charCodeAt(i);
    if (c === 95 || c === 45 || c === 32) continue;
    out += c >= 65 && c <= 90 ? String.fromCharCode(c + 32) : name[i];
  }
  return out;
}

function typeOf(v) {
  if (v === null) return T_NULL;
  if (Array.isArray(v)) return T_ARRAY;
  const t = typeof v;
  if (t === 'string') return T_STRING;
  if (t === 'number') return T_NUMBER;
  if (t === 'boolean') return T_BOOL;
  if (t === 'object') return T_OBJECT;
  return T_STRING;
}

function typeName(mask) {
  for (let i = 0; i < 6; i++) if (mask === 1 << i) return TYPE_NAMES[i];
  const out = [];
  for (let i = 0; i < 6; i++) if ((mask & (1 << i)) !== 0) out.push(TYPE_NAMES[i]);
  return out.join('|');
}

/**
 * One request's shape: every field path with its type, the longest string and the longest
 * array under it, how deep the whole thing goes, and the identity parameters it carries.
 * @param {object|Array} data parsed body, form object or query object
 * @returns {{paths: Map<string, {t: number, len: number, arr: number}>, depth: number, nodes: number, mass: string[], truncated: boolean}}
 */
function summarise(data) {
  const paths = new Map();
  const mass = [];
  let depth = 0;
  let nodes = 0;
  let truncated = false;
  if (data === null || typeof data !== 'object') return { paths, depth, nodes, mass, truncated };
  const stack = [[data, '', 1]];
  while (stack.length !== 0) {
    const [val, prefix, d] = stack.pop();
    if (d > depth) depth = d;
    if (d >= MAX_DEPTH) { truncated = true; continue; }
    if (Array.isArray(val)) {
      const n = val.length < 64 ? val.length : 64;
      for (let i = 0; i < n; i++) {
        if (++nodes > MAX_NODES) { truncated = true; break; }
        const child = val[i];
        record(paths, prefix + '[]', child);
        if (child !== null && typeof child === 'object') stack.push([child, prefix + '[]', d + 1]);
      }
      if (val.length > n) truncated = true;
      continue;
    }
    const keys = Object.keys(val);
    const k = keys.length < 256 ? keys.length : 256;
    for (let i = 0; i < k; i++) {
      if (++nodes > MAX_NODES) { truncated = true; break; }
      const name = keys[i];
      const child = val[name];
      const path = prefix === '' ? name : prefix + '.' + name;
      const short = path.length > PATH_CHARS ? path.slice(0, PATH_CHARS) : path;
      if (paths.size < MAX_PATHS || paths.has(short)) record(paths, short, child);
      else truncated = true;
      if (d <= 4 && MASS_KEYS.has(normalKey(name)) && mass.length < 8) mass.push(name.length > 40 ? name.slice(0, 40) : name);
      if (child !== null && typeof child === 'object') stack.push([child, short, d + 1]);
    }
    if (keys.length > k) truncated = true;
  }
  return { paths, depth, nodes, mass, truncated };
}

function record(paths, path, value) {
  const t = typeOf(value);
  const len = t === T_STRING ? value.length : 0;
  const arr = t === T_ARRAY ? value.length : 0;
  const had = paths.get(path);
  if (had === undefined) { paths.set(path, { t, len, arr }); return; }
  had.t |= t;
  if (len > had.len) had.len = len;
  if (arr > had.arr) had.arr = arr;
}

/** A fresh, empty contract for one route. */
function emptyContract(now) {
  return {
    seen: 0, first: now, last: now, sealed: false,
    paths: new Map(), depth: 0, methods: new Set(), types: new Set(), statuses: new Set(),
    page: 0, batch: 0, bodies: 0, anomalies: 0
  };
}

/**
 * Every route the firewall has watched, with what it accepts. Bounded: the busiest routes
 * are kept, the ones nothing has touched for a day are dropped.
 */
class Contracts {
  /**
   * @param {{samples: number, spanMs: number, maxRoutes: number}} learn
   */
  constructor(learn) {
    this.learn = learn;
    this.map = new Map();
    this.sealedCount = 0;
  }

  /** The contract of a route, or null when the route has never been seen. */
  get(key) {
    return this.map.get(key) || null;
  }

  /** The contract of a route, created when it is new. */
  open(key, now) {
    let c = this.map.get(key);
    if (c !== undefined) return c;
    if (this.map.size >= this.learn.maxRoutes && !this._evict(now)) return null;
    c = emptyContract(now);
    this.map.set(key, c);
    return c;
  }

  /** Fold one clean request into a route's contract. */
  record(key, now, summary, method, contentType, status, extra) {
    const c = this.open(key, now);
    if (c === null) return null;
    c.last = now;
    c.seen++;
    if (c.methods.size < 10) c.methods.add(method);
    if (contentType !== '' && c.types.size < 6) c.types.add(contentType);
    if (c.statuses.size < 16) c.statuses.add(status);
    if (extra !== undefined && extra !== null) {
      if (extra.page > c.page) c.page = extra.page;
      if (extra.batch > c.batch) c.batch = extra.batch;
    }
    if (summary !== null) {
      if (summary.depth > c.depth) c.depth = summary.depth;
      for (const [path, info] of summary.paths) {
        const had = c.paths.get(path);
        if (had === undefined) {
          if (c.paths.size >= MAX_PATHS * 2) continue;
          c.paths.set(path, { t: info.t, len: info.len, arr: info.arr });
          continue;
        }
        had.t |= info.t;
        if (info.len > had.len) had.len = info.len;
        if (info.arr > had.arr) had.arr = info.arr;
      }
      if (summary.paths.size !== 0 || summary.nodes !== 0) c.bodies++;
    }
    if (!c.sealed && c.seen >= this.learn.samples && now - c.first >= this.learn.spanMs) {
      c.sealed = true;
      this.sealedCount++;
    }
    return c;
  }

  /** Drop what has not been used for a day; when that frees nothing, drop the least used route. */
  sweep(now) {
    const stale = now - 86400000;
    for (const [k, c] of this.map) if (c.last < stale) { if (c.sealed) this.sealedCount--; this.map.delete(k); }
  }

  _evict(now) {
    const before = this.map.size;
    this.sweep(now);
    if (this.map.size < before) return true;
    let worst = null;
    let worstSeen = Infinity;
    for (const [k, c] of this.map) if (c.seen < worstSeen) { worstSeen = c.seen; worst = k; }
    if (worst === null) return false;
    const c = this.map.get(worst);
    if (c.sealed) this.sealedCount--;
    this.map.delete(worst);
    return true;
  }

  get size() { return this.map.size; }
}

/**
 * Compare one request against a sealed contract.
 * @param {object} c sealed contract
 * @param {object} s summary of the request
 * @param {object} lim { arrayFactor, arrayFloor, valueFactor, valueFloor, depthSlack, depthFloor }
 * @returns {{rule: string, detail: string}|null} the first thing outside the contract
 */
function compare(c, s, lim) {
  if (s.depth > c.depth + lim.depthSlack && s.depth > lim.depthFloor) {
    return { rule: 'api.deep-nesting', detail: 'depth ' + s.depth + ', route has never gone past ' + c.depth };
  }
  for (const [path, info] of s.paths) {
    const known = c.paths.get(path);
    if (known === undefined) {
      return { rule: 'api.unexpected-field', detail: 'field "' + path + '" is not part of this route' };
    }
    if ((info.t & known.t) !== info.t) {
      return {
        rule: 'api.type-change',
        detail: 'field "' + path + '" arrived as ' + typeName(info.t & ~known.t) + ', the route takes ' + typeName(known.t)
      };
    }
    const arrCap = Math.max(known.arr * lim.arrayFactor, lim.arrayFloor);
    if (info.arr > arrCap) {
      return { rule: 'api.array-explosion', detail: 'field "' + path + '" holds ' + info.arr + ' items, the route has seen at most ' + known.arr };
    }
    const lenCap = Math.max(known.len * lim.valueFactor, lim.valueFloor);
    if (info.len > lenCap) {
      return { rule: 'api.oversized-value', detail: 'field "' + path + '" is ' + info.len + ' bytes, the route has seen at most ' + known.len };
    }
  }
  return null;
}

module.exports = {
  Contracts, summarise, compare, emptyContract, normalKey, typeName,
  MASS_KEYS, MASS_SOFT, T_STRING, T_NUMBER, T_BOOL, T_NULL, T_OBJECT, T_ARRAY
};
