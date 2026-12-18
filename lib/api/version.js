'use strict';

/**
 * API versions.
 *
 * A control written for /v2/transfers does not apply to /v1/transfers, and the old version
 * usually stays reachable for years after everyone stopped reading its code. The versions
 * of a route are found from the path, the version header, the Accept type and the query,
 * and the strictest policy any sibling carries is the one every sibling is held to.
 */

const { TIERS } = require('../core/policy');

/** "v1", "v2.1", "V10": a version segment of a path. Bounded. */
const PATH_VERSION = /^v(\d{1,3})(?:\.(\d{1,3}))?$/i;
/** "application/vnd.acme.v2+json" and "application/json; version=2". */
const TYPE_VERSION = /(?:\.v|version=|;v=)(\d{1,3})(?:\.(\d{1,3}))?/i;

const RANK = { public: 0, authenticated: 1, sensitive: 2, critical: 3 };

/** Where a version was named and which one it is. */
function fromPath(pathLower) {
  const parts = pathLower.split('/');
  for (let i = 1; i < parts.length && i < 8; i++) {
    const p = parts[i];
    if (p.length < 2 || p.length > 8) continue;
    const m = PATH_VERSION.exec(p);
    if (m === null) continue;
    const parts2 = parts.slice();
    parts2[i] = '{v}';
    return { version: Number(m[1]) + (m[2] === undefined ? 0 : Number(m[2]) / 1000), label: p, base: parts2.join('/'), where: 'path' };
  }
  return null;
}

/**
 * The version a request asks for, from wherever it says it.
 * @param {string} pathLower
 * @param {object} headers
 * @param {object|null} query parsed query object, or null
 */
function requested(pathLower, headers, query) {
  const byPath = fromPath(pathLower);
  if (byPath !== null) return byPath;
  const h = headers['x-api-version'] || headers['api-version'] || headers['accept-version'];
  if (typeof h === 'string' && h.length !== 0 && h.length <= 16) {
    const m = PATH_VERSION.exec(h.charCodeAt(0) === 118 || h.charCodeAt(0) === 86 ? h : 'v' + h);
    if (m !== null) return { version: Number(m[1]), label: h, base: pathLower, where: 'header' };
  }
  const accept = headers.accept;
  if (typeof accept === 'string' && accept.length !== 0 && accept.length <= 200 && accept.indexOf('json') !== -1) {
    const m = TYPE_VERSION.exec(accept);
    if (m !== null) return { version: Number(m[1]), label: 'v' + m[1], base: pathLower, where: 'accept' };
  }
  if (query !== null) {
    const v = query.version !== undefined ? query.version : (query['api-version'] !== undefined ? query['api-version'] : query.api_version);
    if (typeof v === 'string' && v.length !== 0 && v.length <= 8) {
      const m = PATH_VERSION.exec(v.charCodeAt(0) === 118 ? v : 'v' + v);
      if (m !== null) return { version: Number(m[1]), label: v, base: pathLower, where: 'query' };
    }
  }
  return null;
}

/**
 * The versioned route groups the configuration declares, with the strictest policy in each
 * group. Built once at startup: a route written for one version decides for all of them.
 * @param {Array} routes resolved cfg.routes
 * @returns {Map<string, {tier: string, declared: Map<string, string>, strictestPattern: string}>}
 */
function groups(routes) {
  const out = new Map();
  for (let i = 0; i < routes.length; i++) {
    const r = routes[i];
    if (typeof r.pattern !== 'string' || r.pattern.length === 0) continue;
    const v = fromPath(r.pattern.toLowerCase());
    if (v === null) continue;
    let g = out.get(v.base);
    if (g === undefined) {
      g = { tier: '', declared: new Map(), strictestPattern: '' };
      out.set(v.base, g);
    }
    const tier = r.tier === undefined ? '' : r.tier;
    g.declared.set(v.label, tier);
    if (tier !== '' && (g.tier === '' || RANK[tier] > RANK[g.tier])) { g.tier = tier; g.strictestPattern = r.pattern; }
  }
  // A group with one version only has nothing to compare, but it still says that this base is versioned.
  return out;
}

/** The stricter of two tiers. */
function stricter(a, b) {
  if (a === '' || a === undefined) return b;
  if (b === '' || b === undefined) return a;
  return RANK[b] > RANK[a] ? b : a;
}

/** Versions the deployment has actually answered, per base route. Bounded. */
class VersionMap {
  constructor(maxBases) {
    this.maxBases = maxBases;
    this.map = new Map(); // base -> Map<label, { seen, first, last, version }>
  }

  record(base, label, version, now) {
    let m = this.map.get(base);
    if (m === undefined) {
      if (this.map.size >= this.maxBases) return;
      m = new Map();
      this.map.set(base, m);
    }
    let e = m.get(label);
    if (e === undefined) {
      if (m.size >= 12) return;
      e = { seen: 0, first: now, last: now, version };
      m.set(label, e);
    }
    e.seen++;
    e.last = now;
  }

  /** The highest version the deployment has served for a base route, or 0. */
  newest(base) {
    const m = this.map.get(base);
    if (m === undefined) return 0;
    let best = 0;
    for (const e of m.values()) if (e.version > best) best = e.version;
    return best;
  }

  toJSON() {
    const out = [];
    for (const [base, m] of this.map) {
      const versions = [];
      for (const [label, e] of m) versions.push({ version: label, requests: e.seen });
      out.push({ route: base, versions });
    }
    return out;
  }
}

module.exports = { requested, fromPath, groups, stricter, VersionMap, TIERS, RANK, PATH_VERSION };
