'use strict';

/**
 * The learning store: what the firewall has seen of the application it protects.
 *
 * Three things live here.
 *
 *   Observations. Per route (named by request.routeKey): how often it is called, by whom,
 *   with what kind of body, from which other origins, and which fields it takes with which
 *   JSON types. Never a value: a field's name and type are recorded, its content is not.
 *   Other modules count their own facets through observe().
 *
 *   Rules in learn. For every rule that only records, how often it would have acted, against
 *   how many clients, and whether any of those clients looked legitimate. A rule that has
 *   watched long enough without touching a legitimate client moves itself to the state its
 *   certainty stands for; a rule that is seen acting against legitimate clients moves itself
 *   one state down. A client counts as legitimate only when the application authenticated it
 *   or the operator says so: evidence a request can mint for itself would let three visitors
 *   retire a rule. Every move is logged, remembered and can be undone.
 *
 *   Trust. A client that is new and anonymous, or that a sure rule has a finding against, adds a tenth
 *   of an observation. Whoever wants to teach the store that an attack is normal traffic has
 *   to outweigh the real clients ten to one, as a client the firewall has nothing against.
 *
 * State is in memory and bounded. With a directory it is also written to one JSON file:
 * atomically, at most every 30 seconds, off the request path, and once when the process
 * ends. Every file is signed, with the deployment's secret or, when it has none, with a key
 * the store keeps beside its files; one that is damaged, foreign, unsigned or signed for
 * another deployment is ignored with a warning, because the same envelope carries the
 * operator's requests to promote and demote rules. A directory that cannot be written
 * switches persistence off with a warning.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { RANK, CERTAINTY, TIERS, normState } = require('./policy');
const { Decisions, proposal } = require('./decisions');

const SCHEMA = 1;
const STORE_FILE = 'learn.json';
const QUEUE_FILE = 'requests.json';
const KEY_FILE = 'key';
const LEARNED_FILE = 'ironwall.learned.json';
const DAY = 86400000;
const MAX_FILE_BYTES = 32 * 1024 * 1024;
const MAX_KEY = 200; // longest route name that is recorded
const MAX_VALUE = 160; // longest facet value that is recorded
const MAX_NAME = 64; // longest field name that is recorded
const MAX_HISTORY = 200;
const MAX_TRACKED_CLIENTS = 1024; // distinct clients remembered per rule
const MAX_WITNESSES = 64;
const KV_NAMESPACES = 64;
const KV_KEYS = 512;
const KV_VALUE_BYTES = 2048;
const PROSE_MIN = 20; // weighted observations before a field counts as free text
const FIELD_KNOWN = 3; // weighted observations before a field counts as part of a route's shape,
const FIELD_SHARE = 0.005; // and the share of the route's observed bodies it has to appear in
const ZERO_MAC = '0'.repeat(64);
const TOTALS = ['n', 'all', 'write', 'auth', 'llm', 'graphql'];
const DOWN = { block: 'guard', guard: 'learn' };
// Categories whose confirmed rules match an attack payload: never demoted without a person saying so.
const PAYLOAD = new Set(['injection', 'payload', 'exploit']);
const RULE_ID = /^[a-z0-9_-]{1,40}(?:\.[a-z0-9_*-]{1,80}){0,4}$/;
// The shape of a client key that names an account the application authenticated. The learn
// module makes these out of its identity, and nothing derived from a request alone looks
// like one.
const ACCOUNT_KEY = /^u:[A-Za-z0-9_-]{1,120}$/;
const ORIGIN = /^[a-z][a-z0-9+.-]{0,30}:\/\/(?:[a-z0-9._-]{1,253}|\[[0-9a-f:.]{2,45}\])(?::\d{1,5})?$/;
const METHOD = /^[A-Z]{1,16}$/;
const PLACEHOLDER = {
  ':n': '\\d{1,32}',
  ':uuid': '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
  ':hex': '[0-9a-f]{16,256}',
  ':id': '[a-z0-9_-]{20,512}'
};

const DEFAULTS = {
  promoteAfter: 7 * DAY, // a rule in learn is watched at least this long
  promoteRequests: 5000, // and over at least this many (weighted) requests
  demoteAfter: 3, // distinct legitimate-looking clients a rule may act against
  demoteWindow: DAY, // within this time
  newClientMs: 600000, // an anonymous client younger than this counts a tenth
  lowWeight: 0.1,
  actorCap: 500, // full-weight observations one client can add per hour
  actorWindow: 3600000,
  minEvidence: 5, // weighted requests before a route or an origin becomes a decision, or a route counts as known
  routeRequests: 100, // weighted requests before a route's baseline counts as settled
  maxRoutes: 2000, maxFacets: 16, maxValues: 64, maxFields: 40, maxClients: 20000, maxRules: 2000,
  writeEvery: 30000
};

function noop() {}
function accountBound(key) { return typeof key === 'string' && ACCOUNT_KEY.test(key); }
function num(v) { return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0; }
function text(v, max) { return typeof v === 'string' ? (v.length <= max ? v : v.slice(0, max)) : ''; }
function list(v) { return Array.isArray(v) ? v : []; }
function hasOwn(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }

function bump(map, key, max) {
  const n = map.get(key);
  if (n !== undefined) map.set(key, n + 1);
  else if (map.size < max) map.set(key, 1);
}

function jsonType(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  const t = typeof v;
  return t === 'number' || t === 'boolean' || t === 'object' ? t : 'string';
}

/** Long free text: a sentence or more. Looks at the first 512 characters only. */
function isProse(s) {
  if (s.length < 40) return false;
  let spaces = 0;
  const end = s.length < 512 ? s.length : 512;
  for (let i = 0; i < end; i++) if (s.charCodeAt(i) === 32 && ++spaces >= 4) return true;
  return false;
}

// ---- files -----------------------------------------------------------------------------------------

/**
 * Wrap a JSON body in the envelope every file of the store has: what it is, the schema
 * version and a keyed hash of the body. An envelope made without a key carries no signature
 * and is refused on the way back in; nothing in the package writes one.
 */
function seal(kind, body, secret) {
  const mac = secret ? crypto.createHmac('sha256', secret).update(kind + '\n' + body).digest('hex') : ZERO_MAC;
  return '{"ironwall":"' + kind + '","schema":' + SCHEMA + ',"mac":"' + mac + '","data":' + body + '}\n';
}

/**
 * The key the store's files are signed with: the deployment's own secret when it has one,
 * otherwise a key the store keeps next to its files. Without one of the two nothing can tell
 * ironwall's own file from one somebody else dropped in the directory, and the file that
 * promotes and demotes rules is worth dropping.
 * @param {string|null} dir
 * @param {Buffer|string|null} secret
 * @param {boolean} create make a key when the directory has none
 * @returns {Buffer|string|null} null when no key could be established
 */
function storeKey(dir, secret, create) {
  if (secret) return secret;
  if (typeof dir !== 'string' || dir.length === 0) return null;
  const file = path.join(dir, KEY_FILE);
  try {
    const key = fs.readFileSync(file);
    return key.length >= 32 ? key : null;
  } catch (e) {
    if (!create || !e || (e.code !== 'ENOENT' && e.code !== 'ENOTDIR')) return null;
  }
  const key = crypto.randomBytes(32);
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    // "wx": whoever created the key owns it. An open that would follow a link somebody else
    // put there, or overwrite a key the last run made, fails instead.
    const fd = fs.openSync(file, 'wx', 0o600);
    try { fs.writeSync(fd, key); } finally { fs.closeSync(fd); }
    return key;
  } catch (e) {
    if (e && e.code === 'EEXIST') {
      try { const found = fs.readFileSync(file); if (found.length >= 32) return found; } catch (_) { /* unreadable: no key */ }
    }
    return null;
  }
}

/**
 * Read an envelope. Throws an Error that says why the file cannot be used.
 * The body is taken from the signed bytes, never from a second parse.
 */
function unseal(kind, content, secret) {
  let obj;
  try { obj = JSON.parse(content); } catch (_) { throw new Error('it is not valid JSON'); }
  if (obj === null || typeof obj !== 'object' || obj.ironwall !== kind) throw new Error('it was not written by ironwall as "' + kind + '"');
  if (obj.schema !== SCHEMA) throw new Error('its schema version is ' + (typeof obj.schema === 'number' ? obj.schema : 'missing') + ', this version reads ' + SCHEMA);
  if (!secret) throw new Error('there is no key to verify it with');
  const head = '{"ironwall":"' + kind + '","schema":' + SCHEMA + ',"mac":"';
  const start = head.length + 64 + '","data":'.length;
  const end = content.lastIndexOf('}');
  if (!content.startsWith(head) || end < start || typeof obj.mac !== 'string' || obj.mac.length !== 64) throw new Error('it is not signed');
  const body = content.slice(start, end);
  const mac = crypto.createHmac('sha256', secret).update(kind + '\n' + body).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(obj.mac))) throw new Error('its signature does not match this deployment\'s secret');
  return JSON.parse(body);
}

/**
 * Write a file so that a reader sees the old content or the new, never half of either.
 * The temporary name is random and the open refuses an existing entry: a predictable name in
 * a directory anything else can write is a symlink waiting to be followed.
 */
function writeAtomic(file, content, mode) {
  const tmp = file + '.' + crypto.randomBytes(8).toString('hex') + '.tmp';
  let fd;
  try {
    fd = fs.openSync(tmp, 'wx', mode);
    fs.writeFileSync(fd, content);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmp, file);
  } catch (e) {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch (_) { /* already gone */ } }
    try { fs.unlinkSync(tmp); } catch (_) { /* nothing was written */ }
    throw e;
  }
}

// Stores that still have something to write when the process ends. Weak, so that a firewall
// that was closed and dropped is not kept alive by this list.
const LIVE = new Set();
let hooked = false;

function atExit() {
  for (const ref of LIVE) {
    const store = ref.deref();
    if (store === undefined) LIVE.delete(ref);
    else if (store.persist && (store.dirty || store.writing)) store.flush();
  }
}

function register(store) {
  if (!hooked) {
    hooked = true;
    process.on('beforeExit', atExit);
    process.on('exit', atExit);
  }
  if (LIVE.size >= 64) for (const ref of LIVE) if (ref.deref() === undefined) LIVE.delete(ref);
  store._ref = new WeakRef(store);
  LIVE.add(store._ref);
}

// ---- the store ---------------------------------------------------------------------------------------

class LearnStore {
  /**
   * @param {object} [options]
   *   dir        directory of the store's file; absent or null keeps everything in memory
   *   readOnly   read the file, never write (the command line)
   *   now        clock, () => epoch milliseconds
   *   policy     the firewall's Policy; without one the store only observes
   *   version    the package version, remembered next to the rule ids
   *   secret     the deployment's own secret (a Buffer), when it has one: files are signed with it
   *   warn(key, message), log(event), emit(name, payload)   where moves and problems are reported
   *   startup()  the decisions the modules raised at startup
   *   scopeOf(ruleId)       which request count a rule is measured against: all|write|auth|llm|graphql
   *   longStanding(ruleId)  true for a check the package has always enforced (never "new")
   *   and any of DEFAULTS
   */
  constructor(options) {
    const o = options || {};
    this.cfg = Object.assign({}, DEFAULTS);
    for (const k of Object.keys(DEFAULTS)) if (typeof o[k] === 'number' && Number.isFinite(o[k]) && o[k] >= 0) this.cfg[k] = o[k];
    this.now = typeof o.now === 'function' ? o.now : Date.now;
    this.policy = o.policy || null;
    this.version = typeof o.version === 'string' ? o.version : '';
    this.secret = o.secret || null;
    this.warn = typeof o.warn === 'function' ? o.warn : noop;
    this.log = typeof o.log === 'function' ? o.log : noop;
    this.emit = typeof o.emit === 'function' ? o.emit : noop;
    this.startup = typeof o.startup === 'function' ? o.startup : null;
    this.scopeOf = typeof o.scopeOf === 'function' ? o.scopeOf : () => 'all';
    this.longStanding = typeof o.longStanding === 'function' ? o.longStanding : () => false;
    this.readOnly = o.readOnly === true;
    this.dir = typeof o.dir === 'string' && o.dir.length !== 0 ? path.resolve(o.dir) : null;
    this.persist = this.dir !== null && !this.readOnly;

    /** route name -> record */
    this.routes = new Map();
    /** client -> { first, last, ok, findings, ... }; in memory only: addresses are not written down */
    this.clients = new Map();
    /** rule id -> record */
    this.rules = new Map();
    /** every rule id that has been seen declared, by this run or an earlier one */
    this.known = new Set();
    /** rule id -> what its module declared, before the store moved anything */
    this.declared = new Map();
    this.totals = { n: 0, all: 0, write: 0, auth: 0, llm: 0, graphql: 0 };
    /** small tallies of other modules: namespace -> key -> value */
    this.kv = new Map();
    /** decision id -> when it was first open */
    this.marks = new Map();
    /** decision id -> the answer the team gave */
    this.closed = new Map();
    this.history = [];
    this.savedStartup = [];
    this.previousVersion = '';
    this.loaded = false;
    this.loadError = '';
    this.booted = false;
    this.dirty = false;
    this.writing = false;
    this.lastWrite = 0;
    this.writes = 0;
    this._operator = 0;
    this._decisions = new Decisions(this);
    if (this.dir !== null) {
      this._load();
      if (this.persist) this._probe();
      if (this.persist) register(this);
    }
  }

  // ---- observations -------------------------------------------------------------------------------

  _route(key, now, create) {
    let r = this.routes.get(key);
    if (r !== undefined || !create) return r === undefined ? null : r;
    if (key.length > MAX_KEY) return null;
    if (this.routes.size >= this.cfg.maxRoutes) this._evictRoute();
    const sp = key.indexOf(' ');
    r = {
      key, method: sp === -1 ? '' : key.slice(0, sp), path: sp === -1 ? key : key.slice(sp + 1), tier: 'sensitive',
      hits: 0, w: 0, firstSeen: now, lastSeen: now, state: 'learning',
      st: [0, 0, 0, 0, 0, 0], cred: 0, ident: 0, anonOk: 0, anonHits: 0,
      write: false, tierSet: false, pub: undefined, facets: null, fields: null, qfields: null, fw: 0
    };
    this.routes.set(key, r);
    return r;
  }

  /** The table is full: the route that trusted clients used least goes, the oldest first among equals. */
  _evictRoute() {
    let worst = null;
    for (const r of this.routes.values()) {
      if (worst === null || r.w < worst.w || (r.w === worst.w && r.lastSeen < worst.lastSeen)) worst = r;
    }
    if (worst !== null) this.routes.delete(worst.key);
  }

  /** The record of a client, created when it is new. */
  client(key, now) {
    let c = this.clients.get(key);
    if (c === undefined) {
      if (this.clients.size >= this.cfg.maxClients) this.clients.delete(this.clients.keys().next().value);
      c = { first: now, last: now, ok: 0, findings: 0, hardRule: '', hardMany: false, win: 0, contrib: 0, blockedBy: '', blockedAt: 0 };
      this.clients.set(key, c);
    } else c.last = now;
    return c;
  }

  /**
   * What an observation from this client counts: 1, or a tenth when a rule that is sure of
   * itself has a finding against the client, or the client is anonymous and has only just
   * appeared. Findings of rules that need knowledge of the application do not count against
   * anybody: those rules are in learn because they misfire on real users, and the users they
   * misfire on are the ones the store has to learn from.
   */
  trust(c, hasIdentity, now) {
    if (c.hardRule !== '') return this.cfg.lowWeight;
    if (!hasIdentity && now - c.first < this.cfg.newClientMs) return this.cfg.lowWeight;
    return c.win === Math.floor(now / this.cfg.actorWindow) && c.contrib >= this.cfg.actorCap ? this.cfg.lowWeight : 1;
  }

  /** trust(), and counted against the client's hourly share: one client cannot be the whole baseline. */
  weigh(c, hasIdentity, now) {
    const win = Math.floor(now / this.cfg.actorWindow);
    if (c.win !== win) { c.win = win; c.contrib = 0; }
    const w = this.trust(c, hasIdentity, now);
    if (w === 1) c.contrib++;
    return w;
  }

  /** A finding against a client. `hard` when the rule is sure enough to guard or block by default. */
  finding(c, ruleId, hard) {
    c.findings++;
    if (!hard) return;
    if (c.hardRule === '') c.hardRule = ruleId;
    else if (c.hardRule !== ruleId) c.hardMany = true;
  }

  /** True when the client has no finding of a sure rule other than `ruleId`. */
  clean(c, ruleId) {
    return c.hardRule === '' || (c.hardRule === ruleId && !c.hardMany);
  }

  /**
   * One finished request. `s`: { key, weight, status, cred, ident, write, tier, tierSet, pub, auth, llm, graphql }.
   * @returns {object|null} the route's record, null when the route is not recorded
   */
  request(s, now) {
    const r = this._route(s.key, now, true);
    if (r === null) return null;
    const w = s.weight;
    r.hits++;
    r.w += w;
    r.lastSeen = now;
    r.tier = s.tier;
    r.tierSet = s.tierSet;
    r.pub = s.pub;
    r.write = s.write;
    const cls = s.status >= 100 && s.status < 600 ? (s.status / 100) | 0 : 0;
    r.st[cls] += w;
    if (s.cred) r.cred += w;
    if (s.ident) r.ident += w;
    if (!s.cred && !s.ident && cls === 2) { r.anonOk += w; r.anonHits++; }
    const t = this.totals;
    t.n++;
    t.all += w;
    if (s.write) t.write += w;
    if (s.auth) t.auth += w;
    if (s.llm) t.llm += w;
    if (s.graphql) t.graphql += w;
    if (r.state === 'learning' && r.w >= this.cfg.routeRequests && now - r.firstSeen >= this.cfg.promoteAfter) r.state = 'enforcing';
    this.dirty = true;
    return r;
  }

  /**
   * Count a value for a route and a facet ("the content types POST /orders is called with").
   * @param {string} route a request.routeKey() name
   * @param {string} facet up to 40 characters
   * @param {string|number|boolean} value up to 160 characters; never a secret, it is written to a file
   * @param {number} [weight] 1 by default; pass what weight(ctx) returns to count by trust
   * @returns {boolean} false when it was not recorded (too long, or the tables are full)
   */
  observe(route, facet, value, weight, now) {
    if (typeof route !== 'string' || typeof facet !== 'string') return false;
    const t = now === undefined ? this.now() : now;
    const r = this._route(route, t, true);
    if (r === null) return false;
    return this.observeIn(r, facet, value, typeof weight === 'number' && weight >= 0 ? weight : 1, t);
  }

  observeIn(r, facet, value, w, now) {
    const v = typeof value === 'string' ? value : String(value);
    if (v.length > MAX_VALUE || facet.length > 40 || facet.length === 0) return false;
    if (r.facets === null) r.facets = new Map();
    let m = r.facets.get(facet);
    if (m === undefined) {
      if (r.facets.size >= this.cfg.maxFacets) return false;
      m = new Map();
      r.facets.set(facet, m);
    }
    let e = m.get(v);
    if (e === undefined) {
      // Full: a value makes room only for one that counts more, so junk cannot push out what real clients send.
      if (m.size >= this.cfg.maxValues) {
        let low = null;
        let lowKey = '';
        for (const [k, x] of m) if (low === null || x[0] < low[0]) { low = x; lowKey = k; }
        if (low === null || low[0] >= w) return false;
        m.delete(lowKey);
      }
      e = [0, now, now];
      m.set(v, e);
    }
    e[0] += w;
    e[2] = now;
    this.dirty = true;
    return true;
  }

  /** The values seen for a route and a facet, most frequent first. */
  seen(route, facet) {
    const r = this.routes.get(route);
    if (r === undefined || r.facets === null) return [];
    const m = r.facets.get(facet);
    if (m === undefined) return [];
    const out = [];
    for (const [value, e] of m) out.push({ value, count: e[0], first: e[1], last: e[2] });
    return out.sort((a, b) => b.count - a.count);
  }

  /** The weighted count of one value, 0 when it was never seen. Two lookups, no allocation. */
  count(route, facet, value) {
    const r = this.routes.get(route);
    if (r === undefined || r.facets === null) return 0;
    const m = r.facets.get(facet);
    if (m === undefined) return 0;
    const e = m.get(typeof value === 'string' ? value : String(value));
    return e === undefined ? 0 : e[0];
  }

  /** How many distinct values a route has shown for a facet (it stops counting at the table's size). */
  distinct(route, facet) {
    const r = this.routes.get(route);
    if (r === undefined || r.facets === null) return 0;
    const m = r.facets.get(facet);
    return m === undefined ? 0 : m.size;
  }

  /** One facet across all routes: [{ route, values: [{ value, count, first, last }] }]. */
  facet(name) {
    const out = [];
    for (const r of this.routes.values()) {
      if (r.facets !== null && r.facets.has(name)) out.push({ route: r.key, values: this.seen(r.key, name) });
    }
    return out;
  }

  /**
   * Record the shape of a key-value input: field names and JSON types, and whether a string
   * field carries long free text. The values themselves are looked at and dropped.
   * @param {'body'|'query'} where
   * @param {boolean} [closed] count what is known, add no new names (the route's shape is being enforced)
   */
  shape(r, where, obj, w, closed) {
    let m = where === 'query' ? r.qfields : r.fields;
    if (m === null) {
      m = new Map();
      if (where === 'query') r.qfields = m; else r.fields = m;
    }
    const max = this.cfg.maxFields;
    let looked = 0;
    if (where !== 'query') r.fw += w;
    for (const name in obj) {
      if (!hasOwn(obj, name)) continue;
      if (++looked > max) break;
      if (name.length > MAX_NAME) continue;
      const v = obj[name];
      const t = jsonType(v);
      let f = m.get(name);
      // Closed: what is not part of the shape yet gains nothing, so that it cannot be dripped in.
      if (closed === true && (f === undefined || !fieldKnown(f, r))) continue;
      if (f === undefined) {
        if (m.size >= max) {
          let low = null;
          let lowKey = '';
          for (const [k, x] of m) if (low === null || x.n < low.n) { low = x; lowKey = k; }
          if (low === null || low.n >= w) continue;
          m.delete(lowKey);
        }
        f = { t, n: 0, s: 0, p: 0, o: 0, kind: t };
        m.set(name, f);
      } else if (t !== f.t && t !== 'null') {
        if (f.t === 'null') f.t = t; else f.o += w;
      }
      f.n += w;
      if (t === 'string') {
        f.s += w;
        if (isProse(v)) f.p += w;
      }
      f.kind = fieldKindOf(f);
    }
    this.dirty = true;
  }

  /**
   * What a field of a route has been learned to be: 'prose' (long free text, from trusted
   * traffic), a JSON type, 'mixed', or '' when nothing is known. Two lookups, no allocation.
   */
  fieldKind(route, where, name) {
    const r = this.routes.get(route);
    if (r === undefined) return '';
    const m = where === 'query' ? r.qfields : r.fields;
    if (m === null) return '';
    const f = m.get(name);
    return f === undefined ? '' : f.kind;
  }

  /**
   * The body fields of a request that a settled route has not been sent by its real clients.
   * @returns {string} '' when every field is known, else the first unknown name and how many more
   */
  unknownFields(r, obj) {
    const m = r.fields;
    const max = this.cfg.maxFields;
    let unknown = 0;
    let first = '';
    let looked = 0;
    for (const name in obj) {
      if (!hasOwn(obj, name)) continue;
      if (++looked > max) break;
      const f = m === null ? undefined : m.get(name);
      if ((f === undefined || !fieldKnown(f, r)) && unknown++ === 0) first = name;
    }
    if (unknown === 0) return '';
    return (first.length > 40 ? first.slice(0, 40) : first).replace(/[^\x20-\x7e]/g, '?') + (unknown > 1 ? ' and ' + (unknown - 1) + ' more' : '');
  }

  /** True once trusted clients have used the route often enough for it to count as part of the application. */
  knowsRoute(key) {
    const r = this.routes.get(key);
    return r !== undefined && r.w >= this.cfg.minEvidence;
  }

  /** The route inventory, busiest first. */
  routeList() {
    const out = [];
    for (const r of this.routes.values()) {
      if (r.hits === 0) continue; // only a facet has been counted there: not a route anybody was answered on
      out.push({ key: r.key, method: r.method, path: r.path, tier: r.tier, hits: r.hits, firstSeen: r.firstSeen, lastSeen: r.lastSeen, state: r.state });
    }
    return out.sort((a, b) => b.hits - a.hits);
  }

  // ---- small tallies of other modules ----------------------------------------------------------------

  get(ns, key) {
    const m = this.kv.get(ns);
    return m === undefined ? undefined : m.get(key);
  }

  set(ns, key, value) {
    if (typeof ns !== 'string' || typeof key !== 'string' || ns.length > 40 || key.length > MAX_KEY) return false;
    let m = this.kv.get(ns);
    if (m === undefined) {
      if (this.kv.size >= KV_NAMESPACES) return false;
      m = new Map();
      this.kv.set(ns, m);
    }
    if (m.size >= KV_KEYS && !m.has(key)) return false;
    m.set(key, value);
    this.dirty = true;
    return true;
  }

  // ---- rules ----------------------------------------------------------------------------------------------

  _rule(id, now) {
    let rec = this.rules.get(id);
    if (rec !== undefined) return rec;
    if (this.rules.size >= this.cfg.maxRules) return null;
    rec = {
      id, since: 0, base: null, hits: 0, clients: 0, legit: 0, lastHit: 0, acted: 0, reports: 0,
      // '' untouched | 'learning' put in learn by the store | 'promoted' | 'demoted'
      state: '', held: false, prev: '', move: null, snap: null,
      routes: new Map(), conflicts: new Map(), fp: new Map(), _clients: new Set(), _legit: new Set(), created: now
    };
    this.rules.set(id, rec);
    return rec;
  }

  _declare(d) {
    this.declared.set(d.id, { state: d.state, certainty: d.certainty, category: d.category, module: d.module, title: d.title });
  }

  /** What was declared for a rule or for the family it belongs to, before the store moved anything. */
  _declaration(id) {
    const own = this.declared.get(id);
    if (own !== undefined) return own;
    if (this.policy === null) return null;
    const d = this.policy.describe(id);
    if (d === null) return null;
    return this.declared.get(d.id) || d;
  }

  /**
   * The state a rule is in by configuration, a move or its declaration. Unlike
   * policy.stateFor this ignores the emergency switches: "everything only reports for an
   * hour" must not look like every rule being in learn.
   */
  baseState(id) {
    const p = this.policy;
    if (p === null) return 'block';
    const set = p.overrides.get(id);
    if (set !== undefined) return set;
    const moved = p.moved.get(id);
    if (moved !== undefined) return moved.state;
    const d = p.describe(id);
    return d === null ? 'block' : d.state;
  }

  /** Where a rule goes when it leaves learn: what was declared, else what its certainty stands for. */
  targetOf(id) {
    const d = this._declaration(id);
    if (d === null) return 'block';
    if (RANK[d.state] >= RANK.guard) return d.state;
    return d.certainty === 'app' ? 'guard' : CERTAINTY[d.certainty];
  }

  /** Confirmed attack payloads, and checks nobody declared: only a person may weaken those. */
  exempt(id) {
    const d = this._declaration(id);
    return d === null || (d.certainty === 'confirmed' && PAYLOAD.has(d.category));
  }

  /**
   * Change a rule's state. One rule is moved through the policy; a family ("sqli.*") is
   * declared again with the new state, because a move names exactly one id.
   */
  _setState(id, state, reason) {
    const p = this.policy;
    if (id.endsWith('.*')) {
      const d = p.describe(id);
      if (d === null || d.id !== id) return false;
      if (d.state !== state) p.register([Object.assign({}, d, { state })], d.module);
      return true;
    }
    p.move(id, state, reason);
    return this.baseState(id) === state;
  }

  /** The record a finding of a rule in learn is counted under: its own when it was moved alone, else its declaration's. */
  _learnKey(id) {
    const own = this.rules.get(id);
    if (own !== undefined && own.move !== null) return id;
    const d = this.policy === null ? null : this.policy.describe(id);
    return d === null ? id : d.id;
  }

  /** A rule in learn would have acted. @returns {string} the record it was counted under, '' when not counted */
  shadowHit(id, clientKey, routeKey, now) {
    const rec = this._rule(this._learnKey(id), now);
    if (rec === null) return '';
    rec.hits++;
    rec.lastHit = now;
    if (!rec._clients.has(clientKey) && rec._clients.size < MAX_TRACKED_CLIENTS) { rec._clients.add(clientKey); rec.clients++; }
    if (routeKey !== '') bump(rec.routes, routeKey, 16);
    this.dirty = true;
    return rec.id;
  }

  /**
   * One of the clients a learning rule would have acted against looked legitimate: the rule
   * stays in learn. `clientKey` has to name an account the application authenticated, for the
   * reason witness() has the same requirement: this keeps a rule out of enforcement for good,
   * and a caller that can mint its own evidence would never let one leave learn.
   */
  legitHit(recId, clientKey, routeKey, now) {
    const rec = this.rules.get(recId);
    if (rec === undefined || !accountBound(clientKey) || rec._legit.has(clientKey)) return;
    if (rec._legit.size < MAX_TRACKED_CLIENTS) rec._legit.add(clientKey);
    rec.legit++;
    if (routeKey !== '') bump(rec.conflicts, routeKey, 16);
    this.dirty = true;
    if (rec.legit === 1) {
      const e = { time: new Date(now).toISOString(), action: 'hold', rule: rec.id, reason: 'it would have acted against a client that looks legitimate' + (routeKey !== '' ? ' on ' + routeKey : '') + '; it stays in learn until somebody decides' };
      this._tell('hold', e);
    }
  }

  /** A rule in guard or block acted. */
  actHit(id, now) {
    const rec = this._rule(id, now);
    if (rec !== null) rec.acted++;
  }

  /** The (weighted) requests a rule has watched since it started learning, on the routes it applies to. */
  requestsSince(rec) {
    const scope = this.scopeOf(rec.id);
    const key = hasOwn(this.totals, scope) ? scope : 'all';
    return Math.max(0, this.totals[key] - (rec.base !== null ? num(rec.base[key]) : 0));
  }

  /** One rule as the report and the decisions see it. Works without a policy from what was saved. */
  ruleView(rec, now) {
    const id = rec.id;
    let v;
    if (this.policy !== null) {
      const d = this._declaration(id);
      const state = this.baseState(id);
      v = { state, learning: state === 'learn', overridden: this.policy.overrides.get(id) !== undefined, certainty: d === null ? 'confirmed' : d.certainty, target: this.targetOf(id) };
      rec.snap = v;
    } else v = rec.snap || { state: '', learning: false, overridden: false, certainty: 'confirmed', target: 'block' };
    const watching = v.learning && rec.since !== 0;
    const age = watching ? Math.max(0, now - rec.since) : 0;
    const requests = watching ? this.requestsSince(rec) : 0;
    return {
      id, state: v.state, learning: v.learning, overridden: v.overridden, certainty: v.certainty, target: v.target,
      status: rec.state, held: rec.held, since: rec.since, age, requests,
      ready: watching && !v.overridden && age >= this.cfg.promoteAfter && requests >= this.cfg.promoteRequests,
      hits: rec.hits, clients: rec.clients, legit: rec.legit, acted: rec.acted, reports: rec.reports, witnesses: rec.fp.size, lastHit: rec.lastHit,
      routes: [...rec.routes.keys()], conflicts: [...rec.conflicts.keys()]
    };
  }

  _tell(name, event) {
    try { this.log(event); } catch (_) { /* a logger that throws changes nothing */ }
    try { this.emit(name, event); } catch (_) { /* nor does a listener */ }
  }

  _record(now, action, rule, from, to, reason, auto) {
    this.history.push({ at: now, action, rule, from, to, reason, auto: auto === true });
    if (this.history.length > MAX_HISTORY) this.history.splice(0, this.history.length - MAX_HISTORY);
    this.dirty = true;
    this._tell(action, { time: new Date(now).toISOString(), action, rule, from, to, reason, automatic: auto === true });
  }

  /**
   * Move a rule up: out of learn to the state its certainty stands for, or to `to`.
   * Configuration wins: a rule whose state the options name is left alone.
   * @returns {boolean} true when the rule moved
   */
  promote(id, to, reason, now, auto) {
    const p = this.policy;
    if (p === null || typeof id !== 'string') return false;
    id = id.toLowerCase();
    if (!RULE_ID.test(id) || p.overrides.get(id) !== undefined) return false;
    const t = now === undefined ? this.now() : now;
    const from = this.baseState(id);
    const target = to === undefined || to === null ? this.targetOf(id) : normState(to, 'state');
    if (target === 'off' || RANK[target] <= RANK[from]) return false;
    const rec = this._rule(id, t);
    if (rec === null) return false;
    const why = reason || 'operator';
    if (!this._setState(id, target, why)) return false;
    rec.state = 'promoted';
    rec.held = false;
    rec.prev = from;
    rec.move = { state: target, reason: why, at: t };
    rec.fp.clear();
    this._record(t, 'promote', id, from, target, why, auto);
    return true;
  }

  /**
   * Move a rule down: a promotion is undone, anything else goes one state down (block to
   * guard, guard to learn), or to `to`. Never to off. A rule that was moved down waits for a
   * person: it is not promoted again by itself.
   * @returns {boolean} true when the rule moved
   */
  demote(id, to, reason, now, auto) {
    const p = this.policy;
    if (p === null || typeof id !== 'string') return false;
    id = id.toLowerCase();
    if (!RULE_ID.test(id) || p.overrides.get(id) !== undefined) return false;
    const t = now === undefined ? this.now() : now;
    const from = this.baseState(id);
    const rec = this._rule(id, t);
    if (rec === null) return false;
    let target;
    if (to !== undefined && to !== null) target = normState(to, 'state');
    else target = rec.state === 'promoted' && rec.prev !== '' && RANK[rec.prev] < RANK[from] && rec.prev !== 'off' ? rec.prev : DOWN[from];
    if (target === undefined || target === 'off' || RANK[target] >= RANK[from]) return false;
    const why = reason || 'operator';
    if (!this._setState(id, target, why)) return false;
    rec.state = 'demoted';
    rec.held = true;
    rec.prev = from;
    rec.move = { state: target, reason: why, at: t };
    rec.fp.clear();
    if (target === 'learn') {
      // What it is seen doing from here on is what a later decision rests on.
      rec.since = t;
      rec.base = Object.assign({}, this.totals);
      rec.hits = 0; rec.clients = 0; rec.legit = 0;
      rec._clients.clear(); rec._legit.clear(); rec.routes.clear(); rec.conflicts.clear();
    }
    this._record(t, 'demote', id, from, target, why, auto);
    if (auto === true) this.warn('demote:' + id, 'rule ' + id + ' was moved from ' + from + ' to ' + target + ': ' + why + '. wall.learn.promote("' + id + '") restores it.');
    return true;
  }

  /**
   * A rule in guard or block acted against a client that looks legitimate.
   * @param {'guard-pass'|'unban'|'operator'} source
   * @param {string} clientKey for 'guard-pass', an account the application authenticated
   * @returns {boolean} true when this made the rule move down
   */
  witness(id, clientKey, now, source) {
    const p = this.policy;
    if (p === null || typeof id !== 'string') return false;
    id = id.toLowerCase();
    if (!RULE_ID.test(id)) return false;
    const rec = this._rule(id, now);
    if (rec === null) return false;
    const operator = source === 'operator';
    if (operator) { rec.reports++; this.dirty = true; }
    // Who may say that a rule stopped a real client: the operator, by reporting it or by
    // unbanning the address it banned, and the application, by having authenticated whoever
    // sent the request. Anything a request can mint on its own is not evidence: a client that
    // waits out a guard and is then answered 200 costs one request, and three such clients
    // would otherwise retire any rule in guard for the life of the deployment.
    if (!operator && source !== 'unban' && !accountBound(clientKey)) return false;
    if (RANK[this.baseState(id)] < RANK.guard || p.overrides.get(id) !== undefined) return false;
    if (this.cfg.demoteAfter <= 0 || (!operator && this.exempt(id))) return false;
    const window = this.cfg.demoteWindow;
    for (const [k, at] of rec.fp) if (now - at >= window) rec.fp.delete(k);
    if (!rec.fp.has(clientKey) && rec.fp.size >= MAX_WITNESSES) return false;
    rec.fp.set(clientKey, now);
    if (rec.fp.size < this.cfg.demoteAfter) return false;
    const n = rec.fp.size;
    return this.demote(id, undefined, 'it acted against ' + n + ' legitimate-looking clients within ' + Math.round(window / 3600000) + ' h (' + source + ')', now, true);
  }

  /** The operator says a rule stopped a real user. Each call counts as one more client unless `clientKey` names one. */
  reportFalsePositive(id, clientKey, now) {
    const t = now === undefined ? this.now() : now;
    const rule = String(id).toLowerCase();
    const demoted = this.witness(rule, clientKey || 'operator:' + (++this._operator), t, 'operator');
    const rec = this.rules.get(rule);
    return { rule, reports: rec === undefined ? 0 : rec.reports, state: this.policy === null ? '' : this.baseState(rule), demoted };
  }

  /** An address was unbanned by hand: the rule that last blocked it gets the benefit of the doubt. */
  unblocked(clientKey, now) {
    const c = this.clients.get(clientKey);
    if (c === undefined || c.blockedBy === '' || now - c.blockedAt >= this.cfg.demoteWindow) return false;
    return this.witness(c.blockedBy, clientKey, now, 'unban');
  }

  /**
   * Once, before traffic: remember what is declared, put back the moves of the last run, and
   * start every rule this deployment has not seen before in learn. With nothing remembered
   * (a first start, or no directory) nothing is moved.
   */
  boot(now) {
    if (this.booted) return;
    this.booted = true;
    const p = this.policy;
    if (p === null) return;
    const t = now === undefined ? this.now() : now;
    const declared = p.list();
    for (const d of declared) this._declare(d);
    for (const rec of this.rules.values()) {
      if (rec.move === null) continue;
      if (rec.id.endsWith('.*') && !this.declared.has(rec.id)) { rec.move = null; continue; }
      this._setState(rec.id, rec.move.state, rec.move.reason);
    }
    if (this.loaded) {
      const since = this.previousVersion !== '' && this.previousVersion !== this.version ? 'new since ' + this.previousVersion : 'new to this deployment';
      for (const d of declared) {
        const id = d.id;
        if (this.known.has(id)) continue;
        const decl = this.declared.get(id);
        // Rules that learn already, long-standing checks and what the options name are left as they are.
        if (RANK[decl.state] < RANK.guard || this.longStanding(id) || p.overrides.get(id) !== undefined) continue;
        const rec = this._rule(id, t);
        if (rec === null || rec.move !== null) continue;
        const reason = since + ': it learns before it enforces';
        if (!this._setState(id, 'learn', reason)) continue;
        rec.state = 'learning';
        rec.held = false;
        rec.prev = decl.state;
        rec.since = t;
        rec.base = Object.assign({}, this.totals);
        rec.move = { state: 'learn', reason, at: t };
        this._record(t, 'learn', id, decl.state, 'learn', reason, true);
      }
    }
    for (const d of declared) this.known.add(d.id);
    // A first start writes nothing until there is something to remember: a firewall that never sees a
    // request (a command, a build step) leaves no directory behind.
    if (this.loaded && this.previousVersion !== this.version) this.dirty = true;
    this.poll(t);
  }

  /**
   * Promote every rule in learn that has earned it: watched for promoteAfter, over
   * promoteRequests requests, without one hit from a client that looked legitimate. Rules
   * that need knowledge of the application are never promoted here; they become a decision.
   * @returns {string[]} the rules that moved
   */
  evaluate(now) {
    const p = this.policy;
    if (p === null) return [];
    const t = now === undefined ? this.now() : now;
    if (!this.booted) this.boot(t);
    const moved = [];
    for (const d of p.list()) {
      const id = d.id;
      if (!this.declared.has(id)) { this._declare(d); this.known.add(id); }
      if (this.baseState(id) !== 'learn' || p.overrides.get(id) !== undefined) continue;
      const rec = this._rule(id, t);
      if (rec === null) continue;
      if (rec.since === 0) {
        rec.since = t;
        rec.base = Object.assign({}, this.totals);
        if (rec.state === '') rec.state = 'learning';
        this.dirty = true;
      }
      if (this.declared.get(id).certainty === 'app' || rec.held || rec.legit !== 0) continue;
      const age = t - rec.since;
      const requests = this.requestsSince(rec);
      if (age < this.cfg.promoteAfter || requests < this.cfg.promoteRequests) continue;
      const reason = 'automatic: watched ' + Math.round(requests) + ' requests over ' + Math.floor(age / DAY) + ' days, ' + rec.hits + ' hits from ' + rec.clients + ' clients, none of them legitimate-looking';
      if (this.promote(id, undefined, reason, t, true)) moved.push(id);
    }
    return moved;
  }

  // ---- decisions and the proposal ------------------------------------------------------------------------------

  /** The open decisions (lib/core/decisions.js). */
  decisions(now) {
    const t = now === undefined ? this.now() : now;
    let startup = this.savedStartup;
    if (this.startup !== null) {
      try { startup = this.startup() || []; } catch (_) { startup = []; }
    }
    return this._decisions.list(t, startup);
  }

  /** The suggested answers to the open decisions as a plain options object. */
  proposal(now) {
    return proposal(this.decisions(now));
  }

  /** What has been observed per route, for the review file: content types and field shapes. Never values. */
  observed() {
    const out = {};
    const shapeOf = (m) => {
      const o = {};
      for (const [name, f] of m) if (f.n >= 1) o[name] = f.kind;
      return o;
    };
    for (const r of this.routes.values()) {
      if (r.w < this.cfg.minEvidence) continue;
      const entry = {};
      if (r.fields !== null && r.fields.size !== 0) entry.body = shapeOf(r.fields);
      if (r.qfields !== null && r.qfields.size !== 0) entry.query = shapeOf(r.qfields);
      if (r.facets !== null) {
        for (const [facet, m] of r.facets) {
          if (facet === 'origin' || facet === 'origin.ok') continue;
          const values = [];
          for (const [value, e] of m) if (e[0] >= 1) values.push(value);
          if (values.length !== 0) entry[facet] = values.sort();
        }
      }
      if (Object.keys(entry).length !== 0) out[r.key] = entry;
    }
    return out;
  }

  stats(now) {
    const t = now === undefined ? this.now() : now;
    const rules = [];
    for (const rec of this.rules.values()) rules.push(this.ruleView(rec, t));
    return {
      persist: this.persist, dir: this.dir, file: this.dir === null ? null : path.join(this.dir, STORE_FILE), loaded: this.loaded,
      version: this.version, previousVersion: this.previousVersion, lastWrite: this.lastWrite, writes: this.writes,
      routes: this.routes.size, clients: this.clients.size, requests: this.totals.n, weighted: this.totals.all,
      totals: Object.assign({}, this.totals), rules, history: this.history.slice()
    };
  }

  // ---- upkeep ------------------------------------------------------------------------------------------------------

  /** Every 30 s: forget idle clients, take the operator's queued requests, promote what is due, write when due. */
  sweep(now) {
    const idle = this.cfg.demoteWindow;
    for (const [k, c] of this.clients) if (now - c.last >= idle) this.clients.delete(k);
    for (const rec of this.rules.values()) {
      if (rec.fp.size !== 0) for (const [k, at] of rec.fp) if (now - at >= idle) rec.fp.delete(k);
    }
    this.poll(now);
    const moved = this.evaluate(now);
    if (this.persist && this.dirty && !this.writing && now - this.lastWrite >= this.cfg.writeEvery) this.flushAsync(now);
    return moved;
  }

  /**
   * The key this store's files are signed and verified with. A deployment secret is used as it
   * is; without one the store keeps its own next to the files, so that a file the directory
   * received from anything else is still refused.
   */
  _signingKey(create) {
    if (this.secret) return this.secret;
    if (this._storeKey === undefined || this._storeKey === null) {
      this._storeKey = storeKey(this.dir, null, create === true && !this.readOnly);
    }
    return this._storeKey;
  }

  /** Take what `ironwall decisions --promote/--demote` left for the running firewall. */
  poll(now) {
    if (this.dir === null || this.readOnly || this.policy === null) return 0;
    const file = path.join(this.dir, QUEUE_FILE);
    let content;
    try {
      if (!fs.existsSync(file)) return 0;
      content = fs.readFileSync(file, 'utf8');
      fs.unlinkSync(file);
    } catch (_) { return 0; }
    let entries;
    try { entries = unseal('requests', content, this._signingKey(true)); } catch (e) {
      this.warn('queue', 'learn: ' + file + ' was ignored because ' + e.message + (this.secret ? ' (run the command with IRONWALL_SECRET set to this deployment\'s secret)' : ''));
      return 0;
    }
    let done = 0;
    for (const e of list(entries).slice(0, 50)) {
      if (e === null || typeof e !== 'object' || typeof e.rule !== 'string' || !RULE_ID.test(e.rule)) continue;
      const to = e.to === 'learn' || e.to === 'guard' || e.to === 'block' ? e.to : undefined;
      if (e.action === 'promote' && this.promote(e.rule, to, 'operator (ironwall decisions)', now, false)) done++;
      else if (e.action === 'demote' && this.demote(e.rule, to, 'operator (ironwall decisions)', now, false)) done++;
    }
    return done;
  }

  // ---- persistence ---------------------------------------------------------------------------------------------------

  /** Persistence needs a directory that exists or can be made. Checked once, so that startup can say so. */
  _probe() {
    try {
      let p = this.dir;
      while (!fs.existsSync(p)) {
        const up = path.dirname(p);
        if (up === p) break;
        p = up;
      }
      if (!fs.statSync(p).isDirectory()) { const e = new Error('not a directory'); e.code = 'ENOTDIR'; throw e; }
      fs.accessSync(p, fs.constants.W_OK);
    } catch (e) { this._persistFailed(e); }
  }

  _persistFailed(e) {
    this.persist = false;
    this.warn('persist', 'learn: cannot write ' + this.dir + ' (' + ((e && e.code) || (e && e.message) || 'error') + '). What is learned stays in memory and is lost at restart. Set learn.dir to a writable directory, or learn.persist: false to say that is intended.');
  }

  _load() {
    const file = path.join(this.dir, STORE_FILE);
    let content;
    try {
      const st = fs.statSync(file);
      if (st.size > MAX_FILE_BYTES) throw new Error('it is larger than ' + MAX_FILE_BYTES + ' bytes');
      content = fs.readFileSync(file, 'utf8');
    } catch (e) {
      if (e && (e.code === 'ENOENT' || e.code === 'ENOTDIR')) return; // nothing was written yet
      this._ignored(file, e);
      return;
    }
    try {
      // A store that cannot verify its own file starts again from nothing: an unverified file
      // carries rule moves, and taking those from whoever wrote the directory last is the hole
      // this is here to close.
      this._restore(unseal('learn', content, this._signingKey(!this.readOnly)));
      this.loaded = true;
    } catch (e) {
      this._reset();
      this._ignored(file, e);
    }
  }

  _ignored(file, e) {
    this.loadError = (e && e.message) || String(e);
    this.warn('load', 'learn: ' + file + ' was ignored because ' + this.loadError + '. Learning starts again from nothing.');
  }

  _reset() {
    this.routes.clear(); this.rules.clear(); this.known.clear(); this.kv.clear(); this.marks.clear();
    this.history = []; this.savedStartup = []; this.previousVersion = '';
    for (const k of TOTALS) this.totals[k] = 0;
  }

  _restore(d) {
    if (d === null || typeof d !== 'object' || Array.isArray(d)) throw new Error('its content is not an object');
    const cfg = this.cfg;
    this.previousVersion = text(d.version, 40);
    const totals = d.totals !== null && typeof d.totals === 'object' ? d.totals : {};
    for (const k of TOTALS) this.totals[k] = num(totals[k]);
    for (const id of list(d.known)) if (typeof id === 'string' && RULE_ID.test(id) && this.known.size < 4 * cfg.maxRules) this.known.add(id);
    for (const pair of list(d.routes)) {
      if (!Array.isArray(pair) || typeof pair[0] !== 'string' || pair[1] === null || typeof pair[1] !== 'object') continue;
      if (this.routes.size >= cfg.maxRoutes) break;
      const o = pair[1];
      const r = this._route(pair[0], num(o.first), true);
      if (r === null) continue;
      r.hits = num(o.n); r.w = num(o.w); r.lastSeen = num(o.last);
      r.state = o.state === 'enforcing' ? 'enforcing' : 'learning';
      r.tier = TIERS.includes(o.tier) ? o.tier : 'sensitive';
      const st = list(o.st);
      for (let i = 0; i < 6; i++) r.st[i] = num(st[i]);
      r.cred = num(o.cred); r.ident = num(o.ident); r.anonOk = num(o.anonOk); r.anonHits = num(o.anonN); r.fw = num(o.fw);
      r.write = o.write === true; r.tierSet = o.tierSet === true;
      r.pub = o.pub === true ? true : (o.pub === false ? false : undefined);
      for (const f of list(o.facets)) {
        if (!Array.isArray(f) || typeof f[0] !== 'string' || f[0].length === 0 || f[0].length > 40) continue;
        if (r.facets === null) r.facets = new Map();
        if (r.facets.size >= cfg.maxFacets) break;
        const m = new Map();
        for (const v of list(f[1])) {
          if (!Array.isArray(v) || typeof v[0] !== 'string' || v[0].length > MAX_VALUE || m.size >= cfg.maxValues) continue;
          m.set(v[0], [num(v[1]), num(v[2]), num(v[3])]);
        }
        r.facets.set(f[0], m);
      }
      for (const where of ['fields', 'qfields']) {
        for (const f of list(o[where])) {
          if (!Array.isArray(f) || typeof f[0] !== 'string' || f[0].length > MAX_NAME || typeof f[1] !== 'string' || f[1].length > 8) continue;
          if (r[where] === null) r[where] = new Map();
          if (r[where].size >= cfg.maxFields) break;
          const field = { t: f[1], n: num(f[2]), s: num(f[3]), p: num(f[4]), o: num(f[5]), kind: '' };
          field.kind = fieldKindOf(field);
          r[where].set(f[0], field);
        }
      }
    }
    for (const pair of list(d.rules)) {
      if (!Array.isArray(pair) || typeof pair[0] !== 'string' || !RULE_ID.test(pair[0]) || pair[1] === null || typeof pair[1] !== 'object') continue;
      const o = pair[1];
      const rec = this._rule(pair[0], num(o.created));
      if (rec === null) break;
      rec.since = num(o.since);
      if (o.base !== null && typeof o.base === 'object') { rec.base = {}; for (const k of TOTALS) rec.base[k] = num(o.base[k]); }
      rec.hits = num(o.hits); rec.clients = num(o.clients); rec.legit = num(o.legit); rec.lastHit = num(o.lastHit);
      rec.acted = num(o.acted); rec.reports = num(o.reports);
      rec.state = o.state === 'learning' || o.state === 'promoted' || o.state === 'demoted' ? o.state : '';
      rec.held = o.held === true;
      rec.prev = o.prev === 'learn' || o.prev === 'guard' || o.prev === 'block' ? o.prev : '';
      // A file can put a rule in learn, guard or block. It can never switch one off.
      if (o.move !== null && typeof o.move === 'object' && (o.move.state === 'learn' || o.move.state === 'guard' || o.move.state === 'block')) {
        rec.move = { state: o.move.state, reason: text(o.move.reason, 300), at: num(o.move.at) };
      }
      if (o.snap !== null && typeof o.snap === 'object') {
        rec.snap = {
          state: text(o.snap.state, 8), learning: o.snap.learning === true, overridden: o.snap.overridden === true,
          certainty: hasOwn(CERTAINTY, o.snap.certainty) ? o.snap.certainty : 'confirmed',
          target: o.snap.target === 'guard' ? 'guard' : 'block'
        };
      }
      for (const [name, max] of [['routes', 16], ['conflicts', 16]]) {
        for (const v of list(o[name])) if (Array.isArray(v) && typeof v[0] === 'string' && v[0].length <= MAX_KEY && rec[name].size < max) rec[name].set(v[0], num(v[1]));
      }
    }
    for (const h of list(d.history).slice(-MAX_HISTORY)) {
      if (h === null || typeof h !== 'object') continue;
      this.history.push({ at: num(h.at), action: text(h.action, 16), rule: text(h.rule, 200), from: text(h.from, 8), to: text(h.to, 8), reason: text(h.reason, 300), auto: h.auto === true });
    }
    for (const m of list(d.marks)) if (Array.isArray(m) && typeof m[0] === 'string' && m[0].length <= 400 && this.marks.size < 1000) this.marks.set(m[0], num(m[1]));
    for (const ns of list(d.kv)) {
      if (!Array.isArray(ns) || typeof ns[0] !== 'string' || ns[0].length > 40 || this.kv.size >= KV_NAMESPACES) continue;
      const m = new Map();
      for (const e of list(ns[1])) if (Array.isArray(e) && typeof e[0] === 'string' && e[0].length <= MAX_KEY && m.size < KV_KEYS) m.set(e[0], e[1]);
      this.kv.set(ns[0], m);
    }
    for (const s of list(d.startup).slice(0, 100)) {
      if (s === null || typeof s !== 'object' || typeof s.id !== 'string' || typeof s.question !== 'string') continue;
      this.savedStartup.push({ id: text(s.id, 200), module: text(s.module, 40) || 'core', question: text(s.question, 500), suggestion: text(s.suggestion, 500), evidence: text(s.evidence, 500) });
    }
  }

  _serialise(now) {
    const routes = [];
    for (const r of this.routes.values()) {
      const o = {
        n: r.hits, w: r.w, first: r.firstSeen, last: r.lastSeen, state: r.state, tier: r.tier, st: r.st,
        cred: r.cred, ident: r.ident, anonOk: r.anonOk, anonN: r.anonHits, write: r.write, tierSet: r.tierSet, fw: r.fw
      };
      if (r.pub !== undefined) o.pub = r.pub;
      if (r.facets !== null) {
        o.facets = [];
        for (const [facet, m] of r.facets) {
          const values = [];
          for (const [value, e] of m) values.push([value, e[0], e[1], e[2]]);
          o.facets.push([facet, values]);
        }
      }
      for (const where of ['fields', 'qfields']) {
        if (r[where] === null) continue;
        o[where] = [];
        for (const [name, f] of r[where]) o[where].push([name, f.t, f.n, f.s, f.p, f.o]);
      }
      routes.push([r.key, o]);
    }
    const rules = [];
    for (const rec of this.rules.values()) {
      if (this.policy !== null) this.ruleView(rec, now); // refreshes the snapshot the command line reads
      rules.push([rec.id, {
        created: rec.created, since: rec.since, base: rec.base, hits: rec.hits, clients: rec.clients, legit: rec.legit, lastHit: rec.lastHit,
        acted: rec.acted, reports: rec.reports, state: rec.state, held: rec.held, prev: rec.prev, move: rec.move, snap: rec.snap,
        routes: [...rec.routes], conflicts: [...rec.conflicts]
      }]);
    }
    const kv = [];
    for (const [ns, m] of this.kv) {
      const entries = [];
      for (const [key, value] of m) {
        let body;
        try { body = JSON.stringify(value); } catch (_) { continue; }
        if (body !== undefined && body.length <= KV_VALUE_BYTES) entries.push([key, value]);
      }
      kv.push([ns, entries]);
    }
    let startup = this.savedStartup;
    if (this.startup !== null) {
      try {
        startup = list(this.startup()).slice(0, 100).map((s) => ({ id: text(s.id, 200), module: text(s.module, 40), question: text(s.question, 500), suggestion: text(s.suggestion, 500), evidence: text(s.evidence, 500) }));
      } catch (_) { startup = []; }
    }
    const key = this._signingKey(true);
    if (!key) throw new Error('no key to sign the store with: ' + path.join(this.dir === null ? '' : this.dir, KEY_FILE) + ' cannot be read or made');
    return seal('learn', JSON.stringify({
      version: this.version, savedAt: now, totals: this.totals, known: [...this.known], routes, rules,
      history: this.history, marks: [...this.marks], kv, startup
    }), key);
  }

  /**
   * Write the store now, synchronously. For the end of the process, the command line and
   * tests; a running firewall writes from its sweep without blocking.
   * @returns {boolean} true when the file was written
   */
  flush(now) {
    if (!this.persist) return false;
    const t = now === undefined ? this.now() : now;
    try {
      const content = this._serialise(t);
      fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
      writeAtomic(path.join(this.dir, STORE_FILE), content, 0o600);
    } catch (e) {
      this._persistFailed(e);
      return false;
    }
    this.dirty = false;
    this.lastWrite = t;
    this.writes++;
    return true;
  }

  /** Write without blocking the event loop on the disk. @returns {Promise<boolean>} */
  flushAsync(now) {
    if (!this.persist || this.writing) return Promise.resolve(false);
    const t = now === undefined ? this.now() : now;
    let content;
    try { content = this._serialise(t); } catch (e) { this._persistFailed(e); return Promise.resolve(false); }
    this.writing = true;
    this.dirty = false;
    this.lastWrite = t;
    const file = path.join(this.dir, STORE_FILE);
    // Random name and an exclusive create, for the reason writeAtomic has one.
    const tmp = file + '.' + crypto.randomBytes(8).toString('hex') + '.bg.tmp';
    return fs.promises.mkdir(this.dir, { recursive: true, mode: 0o700 })
      .then(() => fs.promises.writeFile(tmp, content, { mode: 0o600, flag: 'wx' }))
      .then(() => fs.promises.rename(tmp, file))
      .then(() => { this.writing = false; this.writes++; return true; }, (e) => {
        this.writing = false;
        this.dirty = true;
        this._persistFailed(e);
        fs.promises.unlink(tmp).catch(noop);
        return false;
      });
  }

  /** Write what is left and stop taking part in the end-of-process write. */
  close() {
    if (this.persist && this.dirty) this.flush();
    if (this._ref !== undefined) { LIVE.delete(this._ref); this._ref = undefined; }
  }
}

/** Part of the route's shape: seen often enough, and in a real share of the bodies the route was sent. */
function fieldKnown(f, r) {
  return f.n >= FIELD_KNOWN && f.n >= FIELD_SHARE * r.fw;
}

function fieldKindOf(f) {
  if (f.p >= PROSE_MIN && f.p >= 0.8 * f.s) return 'prose';
  return f.o >= 1 && f.o >= 0.2 * f.n ? 'mixed' : f.t;
}

// ---- the operator's queue (ironwall decisions --promote / --demote) --------------------------------------------

/**
 * Leave a request for the running firewall. It is taken at the next sweep, or at the next start.
 * Signed with the deployment's secret when the caller has one, else with the store's own key:
 * the firewall takes nothing it cannot verify, so an unsigned request would simply be dropped.
 */
function queueRequest(dir, entry, secret) {
  const file = path.join(dir, QUEUE_FILE);
  const key = storeKey(dir, secret, true);
  if (!key) throw new Error('ironwall: ' + path.join(dir, KEY_FILE) + ' cannot be read or made, so the request cannot be signed; set IRONWALL_SECRET to this deployment\'s secret');
  let entries = [];
  try { entries = list(unseal('requests', fs.readFileSync(file, 'utf8'), key)); } catch (_) { entries = []; }
  entries.push(entry);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeAtomic(file, seal('requests', JSON.stringify(entries.slice(-50)), key), 0o600);
  return file;
}

// ---- the reviewed file (ironwall.learned.json) --------------------------------------------------------------------

function fail(file, message) { return new TypeError('ironwall: ' + file + ': ' + message); }

/** "GET /users/:n" -> { method, path }, or null. */
function splitKey(key) {
  const sp = typeof key === 'string' ? key.indexOf(' ') : -1;
  if (sp <= 0 || key.length > MAX_KEY + 20) return null;
  const method = key.slice(0, sp);
  const p = key.slice(sp + 1);
  return METHOD.test(method) && p.charCodeAt(0) === 47 ? { method, path: p.toLowerCase() } : null;
}

function readModes(modes, file, where) {
  const out = [];
  if (modes === undefined) return out;
  if (modes === null || typeof modes !== 'object' || Array.isArray(modes)) throw fail(file, where + ' must be an object of rule id to state');
  for (const id of Object.keys(modes)) {
    if (!RULE_ID.test(id.toLowerCase())) throw fail(file, where + ' names "' + id.slice(0, 60) + '", which is not a rule id');
    out.push([id.toLowerCase(), normState(modes[id], where + '["' + id + '"]')]);
  }
  return out;
}

function onlyKeys(obj, allowed, file, where) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) throw fail(file, where + ' must be an object');
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) throw fail(file, 'unknown setting "' + where + '.' + k.slice(0, 60) + '"');
}

/**
 * Check the options of a learned file and bring them into the form the firewall merges.
 * Strict, like every other option: an unknown name or a wrong type throws.
 * @returns {{routes: Array, origins: string[], modes: Array, decided: Array}}
 */
function checkLearned(options, file) {
  onlyKeys(options, ['routes', 'csrf', 'rules', 'learn'], file, 'options');
  const out = { routes: [], origins: [], modes: [], decided: [] };
  if (options.routes !== undefined) {
    if (options.routes === null || typeof options.routes !== 'object' || Array.isArray(options.routes)) throw fail(file, 'options.routes must be an object keyed by "METHOD /path"');
    const keys = Object.keys(options.routes);
    if (keys.length > 500) throw fail(file, 'options.routes has more than 500 routes');
    for (const key of keys) {
      const k = splitKey(key);
      if (k === null) throw fail(file, 'options.routes key "' + key.slice(0, 80) + '" must look like "GET /path"');
      const spec = options.routes[key];
      const where = 'options.routes["' + key + '"]';
      onlyKeys(spec, ['public', 'tier', 'rules'], file, where);
      const r = { key: k.method + ' ' + k.path, method: k.method, path: k.path, modes: [] };
      if (spec.public !== undefined) {
        if (typeof spec.public !== 'boolean') throw fail(file, where + '.public must be true or false');
        r.public = spec.public;
      }
      if (spec.tier !== undefined) {
        if (!TIERS.includes(spec.tier)) throw fail(file, where + '.tier must be one of ' + TIERS.join(', '));
        r.tier = spec.tier;
      }
      if (spec.rules !== undefined) {
        onlyKeys(spec.rules, ['modes'], file, where + '.rules');
        r.modes = readModes(spec.rules.modes, file, where + '.rules.modes');
      }
      out.routes.push(r);
    }
  }
  if (options.csrf !== undefined) {
    onlyKeys(options.csrf, ['trustedOrigins'], file, 'options.csrf');
    const origins = options.csrf.trustedOrigins === undefined ? [] : options.csrf.trustedOrigins;
    if (!Array.isArray(origins) || origins.length > 200) throw fail(file, 'options.csrf.trustedOrigins must be an array of at most 200 origins');
    for (const o of origins) {
      const s = typeof o === 'string' ? o.toLowerCase().replace(/\/$/, '') : '';
      if (s.length > 300 || !ORIGIN.test(s)) throw fail(file, 'options.csrf.trustedOrigins has an entry that is not an origin like "https://app.example.com"');
      out.origins.push(s);
    }
  }
  if (options.rules !== undefined) {
    onlyKeys(options.rules, ['modes'], file, 'options.rules');
    out.modes = readModes(options.rules.modes, file, 'options.rules.modes');
  }
  if (options.learn !== undefined) {
    onlyKeys(options.learn, ['decided'], file, 'options.learn');
    out.decided = readDecided(options.learn.decided, file + ': options.learn.decided');
  }
  return out;
}

/** learn.decided: { 'decision id': 'the answer' } or a list of ids. */
function readDecided(decided, where) {
  const out = [];
  if (decided === undefined) return out;
  if (Array.isArray(decided)) {
    for (const id of decided) {
      if (typeof id !== 'string' || id.length === 0 || id.length > 400) throw new TypeError('ironwall: ' + where + ' must list decision ids');
      out.push([id, 'decided']);
    }
    return out;
  }
  if (decided === null || typeof decided !== 'object') throw new TypeError('ironwall: ' + where + ' must be an object of decision id to answer, or a list of ids');
  for (const id of Object.keys(decided)) {
    if (id.length > 400 || (typeof decided[id] !== 'string' && typeof decided[id] !== 'boolean')) throw new TypeError('ironwall: ' + where + '["' + id.slice(0, 60) + '"] must be a string');
    out.push([id, String(decided[id]).slice(0, 200)]);
  }
  return out;
}

/**
 * Read a learned file.
 * @returns {object|null} null when there is no file; { file, options, merged } otherwise
 * @throws {TypeError} when the file is there and cannot be used: what a team reviewed and asked for is not dropped silently
 */
function readLearned(file) {
  let content;
  try { content = fs.readFileSync(file, 'utf8'); } catch (e) {
    if (e && e.code === 'ENOENT') return null;
    throw fail(file, 'cannot be read (' + ((e && e.code) || 'error') + ')');
  }
  let obj;
  try { obj = JSON.parse(content); } catch (_) { throw fail(file, 'is not valid JSON'); }
  if (obj === null || typeof obj !== 'object' || obj.ironwall !== 'learned') throw fail(file, 'is not a file written by "ironwall apply"');
  if (obj.schema !== SCHEMA) throw fail(file, 'has schema version ' + (typeof obj.schema === 'number' ? obj.schema : 'missing') + ', this version reads ' + SCHEMA);
  const options = obj.options === undefined ? {} : obj.options;
  return { file, options, merged: checkLearned(options, file) };
}

/** Add a proposal to options that were already reviewed. What is in the file stays as it is. */
function mergeOptions(kept, added) {
  const out = JSON.parse(JSON.stringify(kept || {}));
  if (added.routes !== undefined) {
    if (out.routes === undefined) out.routes = {};
    for (const key of Object.keys(added.routes)) {
      const have = out.routes[key];
      if (have === undefined) { out.routes[key] = added.routes[key]; continue; }
      const add = added.routes[key];
      for (const k of ['public', 'tier']) if (have[k] === undefined && add[k] !== undefined) have[k] = add[k];
      if (add.rules !== undefined) {
        if (have.rules === undefined) have.rules = { modes: {} };
        if (have.rules.modes === undefined) have.rules.modes = {};
        for (const id of Object.keys(add.rules.modes)) if (have.rules.modes[id] === undefined) have.rules.modes[id] = add.rules.modes[id];
      }
    }
  }
  if (added.csrf !== undefined) {
    if (out.csrf === undefined) out.csrf = {};
    out.csrf.trustedOrigins = [...new Set([...(out.csrf.trustedOrigins || []), ...added.csrf.trustedOrigins])].sort();
  }
  if (added.rules !== undefined) {
    if (out.rules === undefined) out.rules = {};
    if (out.rules.modes === undefined) out.rules.modes = {};
    for (const id of Object.keys(added.rules.modes)) if (out.rules.modes[id] === undefined) out.rules.modes[id] = added.rules.modes[id];
  }
  if (added.learn !== undefined) {
    if (out.learn === undefined) out.learn = {};
    if (out.learn.decided === undefined || Array.isArray(out.learn.decided)) {
      const ids = out.learn.decided || [];
      out.learn.decided = {};
      for (const id of ids) out.learn.decided[id] = 'decided';
    }
    for (const id of Object.keys(added.learn.decided)) if (out.learn.decided[id] === undefined) out.learn.decided[id] = added.learn.decided[id];
  }
  return out;
}

/**
 * Write the proposal for review. Options already in the file are kept (they were reviewed,
 * and what has been applied is no longer proposed); new suggestions are added.
 * @returns {{file: string, options: object, added: number}}
 */
function writeLearned(file, proposed, extra) {
  const existing = readLearned(file);
  const options = mergeOptions(existing === null ? {} : existing.options, proposed);
  checkLearned(options, file);
  const body = {
    ironwall: 'learned', schema: SCHEMA, generated: new Date((extra && extra.now) || Date.now()).toISOString(), version: (extra && extra.version) || '',
    note: 'Proposed by ironwall from observed traffic. Review "options", then start the firewall with learn: { apply: true }. Only "options" is read.',
    options,
    decisions: ((extra && extra.decisions) || []).map((d) => ({ id: d.id, question: d.question, suggestion: d.suggestion, evidence: d.evidence, ageDays: d.ageDays })),
    observed: (extra && extra.observed) || {}
  };
  fs.mkdirSync(path.dirname(file), { recursive: true });
  writeAtomic(file, JSON.stringify(body, null, 2) + '\n', 0o644);
  const count = (o) => Object.keys(o.routes || {}).length + ((o.csrf && o.csrf.trustedOrigins) || []).length + Object.keys((o.rules && o.rules.modes) || {}).length + Object.keys((o.learn && o.learn.decided) || {}).length;
  return { file, options, added: count(options) - (existing === null ? 0 : count(existing.options)) };
}

/**
 * A matcher for a learned route: exactly that route, with the identifier placeholders of
 * request.routeKey ("/users/:n/orders/:uuid"), or everything under a folder ("/assets/*").
 * The expression is built from escaped text and fixed pieces with bounded repeats.
 */
function routeMatcher(pattern) {
  const p = pattern.toLowerCase();
  if (p.endsWith('/*')) {
    const pre = p.slice(0, -1);
    return (x, xl) => (xl === undefined ? x.toLowerCase() : xl).startsWith(pre);
  }
  if (p.indexOf('/:') === -1) return (x, xl) => (xl === undefined ? x.toLowerCase() : xl) === p;
  const parts = p.split('/').map((seg) => (hasOwn(PLACEHOLDER, seg) ? PLACEHOLDER[seg] : seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  const re = new RegExp('^' + parts.join('/') + '$');
  return (x, xl) => {
    const s = xl === undefined ? x.toLowerCase() : xl;
    return s.length <= 2048 && re.test(s);
  };
}

module.exports = {
  LearnStore, DEFAULTS, SCHEMA, STORE_FILE, QUEUE_FILE, KEY_FILE, LEARNED_FILE, RULE_ID, ORIGIN, PAYLOAD,
  seal, unseal, storeKey, queueRequest, readLearned, writeLearned, checkLearned, readDecided, mergeOptions, routeMatcher, isProse
};
