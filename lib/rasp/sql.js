'use strict';

/**
 * Query-time SQL injection guard.
 *
 * A pattern filter in front of the application has to guess what the database
 * will make of a value. This guard does not guess: it looks at the SQL text the
 * application is about to run and asks whether a value from the request sits in
 * it as plain data, or reaches beyond the place it was put.
 *
 * The test: replace the value inside the query with neutral filler of the same
 * length and cut both versions into tokens. If the token boundaries are the same,
 * the value is data (a string's content, a number, a name). If they differ, the
 * value brought syntax of its own - a quote that closes the string, an operator,
 * a comment, a second statement - and the query is not run.
 *
 * Queries with bound parameters pass untouched, because the values never enter
 * the SQL text. Nothing here parses SQL grammar; a tokenizer is enough, and it is
 * linear in the query length.
 */

const { inputsOf, findIn } = require('./inputs');
const { IronwallError } = require('../guard');

const PROTECTED = Symbol.for('ironwall.db');

const T_WS = 0;
const T_COMMENT = 1;
const T_STRING = 2;
const T_WORD = 3;
const T_NUMBER = 4;
const T_OP = 5;

const DIALECTS = {
  // Standard-conforming strings: a backslash is an ordinary character.
  standard: { backslash: false, hash: false, dashSpace: false, dollar: true, bracket: false, backtick: true, nested: true },
  postgres: { backslash: false, hash: false, dashSpace: false, dollar: true, bracket: false, backtick: false, nested: true },
  sqlite: { backslash: false, hash: false, dashSpace: false, dollar: false, bracket: true, backtick: true, nested: false },
  mssql: { backslash: false, hash: false, dashSpace: false, dollar: false, bracket: true, backtick: false, nested: true },
  // MySQL and MariaDB: backslash escapes inside strings, "#" comments, "--" needs a following space.
  mysql: { backslash: true, hash: true, dashSpace: true, dollar: false, bracket: false, backtick: true, nested: false }
};
DIALECTS.mariadb = DIALECTS.mysql;
DIALECTS.pg = DIALECTS.postgres;
DIALECTS.postgresql = DIALECTS.postgres;
DIALECTS.mysql2 = DIALECTS.mysql;
DIALECTS.sqlite3 = DIALECTS.sqlite;
DIALECTS['better-sqlite3'] = DIALECTS.sqlite;
DIALECTS.tedious = DIALECTS.mssql;

// When the database is not known, a query must hold up under both families of quoting rules.
const UNKNOWN = [DIALECTS.standard, DIALECTS.mysql];

function isWordStart(c) { return (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || c === 95 || c > 127; }
function isWordPart(c) { return isWordStart(c) || (c >= 48 && c <= 57) || c === 36; }
function isDigit(c) { return c >= 48 && c <= 57; }
function isSpace(c) { return c === 32 || (c >= 9 && c <= 13) || c === 0 || c === 160; }

/**
 * Cut SQL text into tokens.
 * @param {string} sql
 * @param {object} d dialect flags
 * @returns {{starts: number[], ends: number[], types: number[]}}
 */
function tokenize(sql, d) {
  const starts = [];
  const ends = [];
  const types = [];
  const n = sql.length;
  let i = 0;
  while (i < n) {
    const c = sql.charCodeAt(i);
    const start = i;
    let type;
    if (isSpace(c)) {
      i++;
      while (i < n && isSpace(sql.charCodeAt(i))) i++;
      type = T_WS;
    } else if (c === 45 && sql.charCodeAt(i + 1) === 45 && (!d.dashSpace || i + 2 >= n || sql.charCodeAt(i + 2) <= 32)) { // --
      i += 2;
      while (i < n && sql.charCodeAt(i) !== 10 && sql.charCodeAt(i) !== 13) i++;
      type = T_COMMENT;
    } else if (c === 35 && d.hash) { // #
      i++;
      while (i < n && sql.charCodeAt(i) !== 10 && sql.charCodeAt(i) !== 13) i++;
      type = T_COMMENT;
    } else if (c === 47 && sql.charCodeAt(i + 1) === 42) { // /*
      if (d.backslash && sql.charCodeAt(i + 2) === 33) {
        // MySQL runs the content of /*! ... */ ; treat the marker as punctuation so the content is tokenised as code.
        i += 3;
        while (i < n && isDigit(sql.charCodeAt(i))) i++;
        type = T_OP;
      } else {
        i += 2;
        let depth = 1;
        while (i < n && depth > 0) {
          const k = sql.charCodeAt(i);
          if (k === 42 && sql.charCodeAt(i + 1) === 47) { depth--; i += 2; } else if (d.nested && k === 47 && sql.charCodeAt(i + 1) === 42) { depth++; i += 2; } else i++;
        }
        type = T_COMMENT;
      }
    } else if (c === 39 || c === 34 || (c === 96 && d.backtick)) { // ' " `
      i = endOfQuoted(sql, i, c, d.backslash && c !== 96);
      type = T_STRING;
    } else if (c === 91 && d.bracket) { // [name]
      i++;
      while (i < n) {
        if (sql.charCodeAt(i) === 93) { if (sql.charCodeAt(i + 1) === 93) { i += 2; continue; } i++; break; }
        i++;
      }
      type = T_STRING;
    } else if (c === 36 && d.dollar) { // $tag$ ... $tag$  or  $1
      let j = i + 1;
      while (j < n && isWordPart(sql.charCodeAt(j)) && sql.charCodeAt(j) !== 36) j++;
      if (sql.charCodeAt(j) === 36 && !(j > i + 1 && isDigit(sql.charCodeAt(i + 1)))) {
        const tag = sql.slice(i, j + 1);
        const close = sql.indexOf(tag, j + 1);
        i = close === -1 ? n : close + tag.length;
        type = T_STRING;
      } else {
        i = j;
        if (i === start + 1) type = T_OP; else type = T_WORD;
      }
    } else if (isDigit(c) || (c === 46 && isDigit(sql.charCodeAt(i + 1)))) {
      i++;
      while (i < n) {
        const k = sql.charCodeAt(i);
        if (isDigit(k) || k === 46 || isWordStart(k)) { i++; continue; }
        // exponent sign: 1e+5
        if ((k === 43 || k === 45) && (sql.charCodeAt(i - 1) | 32) === 101 && isDigit(sql.charCodeAt(i + 1)) && isDigit(sql.charCodeAt(start))) { i++; continue; }
        break;
      }
      type = T_NUMBER;
    } else if (isWordStart(c) || c === 64 || (c === 36 && !d.dollar)) { // identifier, keyword, @variable
      i++;
      while (i < n && (isWordPart(sql.charCodeAt(i)) || sql.charCodeAt(i) === 64)) i++;
      type = T_WORD;
      // String prefixes: N'..', E'..', B'..', X'..', U&'..'
      const next = sql.charCodeAt(i);
      if (next === 39 && i - start === 1) {
        const p = c | 32;
        if (p === 101 || p === 110 || p === 98 || p === 120) { i = endOfQuoted(sql, i, 39, d.backslash || p === 101); type = T_STRING; }
      } else if (next === 38 && i - start === 1 && (c | 32) === 117 && sql.charCodeAt(i + 1) === 39) {
        i = endOfQuoted(sql, i + 1, 39, d.backslash); type = T_STRING;
      }
    } else if (c === 58 && isWordStart(sql.charCodeAt(i + 1))) { // :named parameter
      i += 2;
      while (i < n && isWordPart(sql.charCodeAt(i))) i++;
      type = T_WORD;
    } else {
      i++;
      type = T_OP;
    }
    starts.push(start);
    ends.push(i);
    types.push(type);
  }
  return { starts, ends, types };
}

function endOfQuoted(sql, i, quote, backslash) {
  const n = sql.length;
  i++;
  while (i < n) {
    const k = sql.charCodeAt(i);
    if (backslash && k === 92) { i += 2; continue; }
    if (k === quote) {
      if (sql.charCodeAt(i + 1) === quote) { i += 2; continue; }
      return i + 1;
    }
    i++;
  }
  return n;
}

function sameBoundaries(a, b) {
  const n = a.starts.length;
  if (n !== b.starts.length) return false;
  for (let i = 0; i < n; i++) if (a.starts[i] !== b.starts[i] || a.ends[i] !== b.ends[i]) return false;
  return true;
}

function tokenAt(tok, pos) {
  let lo = 0;
  let hi = tok.starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (tok.ends[mid] <= pos) lo = mid + 1; else hi = mid;
  }
  return lo;
}

const IDENT = '[a-z_][\\w$]*(?:\\.[a-z_][\\w$]*){0,2}';
const SORT_ITEM = IDENT + '(?:\\s+(?:asc|desc))?(?:\\s+nulls\\s+(?:first|last))?';
const BENIGN = [
  /^[+-]?\s*(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/,                                     // a signed number
  /^[+-]?\d+(?:\.\d+)?(?:\s*,\s*[+-]?\d+(?:\.\d+)?)+$/,                                   // a list of numbers
  new RegExp('^' + SORT_ITEM + '(?:\\s*,\\s*' + SORT_ITEM + ')*$')                        // column names, with optional sort direction
];
// Two or three plain words that the developer's own SQL may contain and that cannot do harm by themselves.
const WORDS = /^[a-z_]+(?: [a-z_]+){1,2}$/;
const RISKY_WORD = /\b(?:or|and|xor|not|true|false|null|in|like|is|between|exists|union|where|having|for|update|delete|drop|insert|into|set|exec|execute|call|select|from|sleep|benchmark|case|when|then|else|limit|offset)\b/;
const SPECIAL_IN_STRING = /['"`\\]/;
const MAX_OCCURRENCES = 400;
// Each occurrence rebuilds and re-tokenises the whole query, so the count alone does not bound
// the work: 400 occurrences in a 400 kB bulk insert is ~320 MB of transient strings per request.
const MAX_REWRITE_BYTES = 4 * 1048576;

/**
 * Does `value`, found at `pos` in `sql`, act as anything other than data under dialect `d`?
 * `cache` holds the tokens of the unmodified query per dialect.
 */
function altersQuery(sql, value, pos, d, cache) {
  let tok = cache.get(d);
  if (tok === undefined) { tok = tokenize(sql, d); cache.set(d, tok); }
  const end = pos + value.length;
  const ti = tokenAt(tok, pos);
  // Fast path: wholly inside the content of one string or comment and without characters that could end it.
  if (tok.starts[ti] < pos && tok.ends[ti] > end) {
    const t = tok.types[ti];
    if (t === T_STRING && !SPECIAL_IN_STRING.test(value) && value.indexOf('$') === -1 && value.indexOf(']') === -1) return false;
    if (t === T_COMMENT && value.indexOf('*/') === -1 && value.indexOf('\n') === -1 && value.indexOf('\r') === -1) return false;
  }
  const filler = sql.slice(0, pos) + 'x'.repeat(value.length) + sql.slice(end);
  if (sameBoundaries(tok, tokenize(filler, d))) return false;
  const text = value.trim();
  for (let i = 0; i < BENIGN.length; i++) if (BENIGN[i].test(text)) return false;
  if (WORDS.test(text) && !RISKY_WORD.test(text)) return false;
  return true;
}

/**
 * Check SQL text against a list of request values.
 * @param {string} sql
 * @param {object} idx result of inputsOf()
 * @param {string|null} dialect
 * @returns {string|null} the offending request value, or null
 */
function findInjection(sql, idx, dialect, params) {
  if (idx.list.length === 0 || sql.length < 3) return null;
  const lower = sql.toLowerCase();
  const dialects = dialect && DIALECTS[dialect] ? [DIALECTS[dialect]] : UNKNOWN;
  const cache = new Map();
  let bound; // lower-cased text of the parameters bound to this query, built only when needed
  let culprit = null;
  let work = 0;
  let rewritten = 0;
  // Two characters are enough to change a query: "1#" or "1--" comments away the rest of a WHERE
  // clause. Values shorter than that are a single character and cannot carry both a value and syntax.
  findIn(idx, lower, 2, (value, pos) => {
    // Every occurrence costs a pass over the query. A request that plants hundreds of values which all
    // occur in the query text is not a normal request; it is refused instead of being given unlimited work.
    rewritten += sql.length;
    if (++work > MAX_OCCURRENCES || rewritten > MAX_REWRITE_BYTES) { culprit = value; return true; }
    for (let k = 0; k < dialects.length; k++) {
      if (!altersQuery(lower, value, pos, dialects[k], cache)) continue;
      // The same value was handed over as a bound parameter: the developer treats it as data, and its
      // appearance in the SQL text is the developer's own wording, not something the request put there.
      if (bound === undefined) bound = boundText(params);
      if (bound !== null && bound.indexOf(value) !== -1) return false;
      culprit = value;
      return true;
    }
    return false;
  });
  return culprit;
}

function boundText(params) {
  if (params === null || params === undefined || typeof params !== 'object') return null;
  const vals = Array.isArray(params) ? params : Object.values(params);
  let out = '';
  for (let i = 0; i < vals.length && i < 1000; i++) {
    const v = vals[i];
    if (typeof v === 'string') out += '\u0000' + v.toLowerCase();
    else if (Array.isArray(v)) { for (let k = 0; k < v.length && k < 1000; k++) if (typeof v[k] === 'string') out += '\u0000' + v[k].toLowerCase(); }
  }
  return out.length === 0 ? null : out;
}

function sqlTextOf(arg) {
  if (typeof arg === 'string') return arg;
  if (arg !== null && typeof arg === 'object' && !Array.isArray(arg)) {
    if (typeof arg.text === 'string') return arg.text;
    if (typeof arg.sql === 'string') return arg.sql;
    if (typeof arg.query === 'string') return arg.query;
  }
  return null;
}

/**
 * Check a query in the context of the request being handled.
 * @returns {IronwallError|null} the error to raise when the query must not run
 */
function inspect(guard, sql, dialect, params) {
  const ctx = guard._current();
  if (ctx === null) return null;
  let culprit = null;
  try {
    culprit = findInjection(sql, inputsOf(ctx), dialect, params);
  } catch (e) { guard._internalError(e, 'sql'); return null; }
  if (culprit === null) return null;
  const stop = guard._sinkViolation('sqli.query', 'request value changes the query: ' + culprit.slice(0, 100));
  return stop ? new IronwallError('sqli.query') : null;
}

/** For clients that are not wrapped: check one query by hand. Throws when it must not run. */
function checkCurrent(guard, sql, opts) {
  const err = inspect(guard, String(sql), opts && opts.dialect ? String(opts.dialect).toLowerCase() : null, opts && opts.params);
  if (err !== null) throw err;
  return true;
}

function detectDialect(client) {
  try {
    if (!client) return null;
    if (typeof client.getDialect === 'function') return String(client.getDialect()).toLowerCase(); // Sequelize
    const kc = client.client && client.client.config && client.client.config.client;         // Knex
    if (typeof kc === 'string') return kc.toLowerCase();
    const name = client.constructor && client.constructor.name;
    if (client.connectionParameters !== undefined || (client.options && client.Client !== undefined) || name === 'BoundPool') return 'postgres';
    if (typeof client.escape === 'function' && typeof client.format === 'function') return 'mysql';
    if (client.config && (client.config.connectionConfig !== undefined || typeof client.execute === 'function')) return 'mysql';
    if (typeof client.request === 'function' && typeof client.connect === 'function' && typeof client.query === 'function' && client.config && client.config.server !== undefined) return 'mssql';
    if (typeof client.prepare === 'function' && typeof client.exec === 'function' && typeof client.query !== 'function') return 'sqlite';
  } catch (_) { /* a getter threw; treat as unknown */ }
  return null;
}

const QUERY_METHODS = ['query', 'execute', 'exec', 'run', 'all', 'get', 'each', 'prepare', 'raw', 'unsafe', 'queryRaw', 'executeRaw', '$queryRawUnsafe', '$executeRawUnsafe', 'batch', 'multi', 'iterate', 'values', 'pragma'];
const HANDOUT_METHODS = ['connect', 'getConnection', 'acquire', 'promise', 'transaction', 'begin', 'reserve', 'acquireConnection'];
const SYNC_METHODS = new Set(['prepare', 'pragma']);
// What a prepared statement or a query builder is run with once it has been handed back.
const STATEMENT_METHODS = ['run', 'get', 'all', 'execute'];
// Knex hands its own client object the finished SQL, which is where every builder chain ends up.
const KNEX_METHODS = ['query', '_query', 'stream', '_stream'];

/** Raise the refusal the way the method that was called reports failure. */
function refuse(err, args, sync) {
  const last = args.length > 0 ? args[args.length - 1] : undefined;
  if (typeof last === 'function') { process.nextTick(last, err); return undefined; }
  if (sync) throw err;
  const p = Promise.reject(err);
  p.catch(() => { /* the caller decides how to handle it; this only keeps an unobserved rejection from ending the process */ });
  return p;
}

/** The bound values of a call, whichever name the driver gives them. */
function paramsOf(first, second) {
  if (second !== null && second !== undefined && typeof second === 'object') {
    if (!Array.isArray(second)) {
      const bound = second.replacements || second.bind || second.values || second.params || second.bindings;
      if (bound !== null && bound !== undefined && typeof bound === 'object') return bound;
    }
    return second;
  }
  if (first !== null && typeof first === 'object') return first.values || first.params || first.bindings || first.replacements || first.bind;
  return undefined;
}

/**
 * Guard a prepared statement or query builder that a client handed back.
 * Its SQL text is checked again when it runs: the statement may have been built outside the
 * request that uses it, and only now is there a request to compare it with.
 */
function wrapStatement(guard, stmt, sql, dialect, sync, bound, origin) {
  if (stmt[PROTECTED] === true) return stmt;
  try { Object.defineProperty(stmt, PROTECTED, { value: true, enumerable: false, configurable: true }); } catch (_) { return stmt; }
  for (const name of STATEMENT_METHODS) {
    const orig = stmt[name];
    if (typeof orig !== 'function') continue;
    const guarded = function ironwallStatement() {
      // Run under the request that prepared it, the text has already been checked.
      if (guard._current() === origin) return orig.apply(this, arguments);
      const args = arguments.length === 0 ? undefined : Array.prototype.slice.call(arguments);
      // The values the statement was prepared with count as bound values here too.
      const params = bound === undefined || bound === null ? args : (args === undefined ? bound : [bound, args]);
      const err = inspect(guard, sql, dialect, params);
      if (err !== null) return refuse(err, arguments, sync);
      return orig.apply(this, arguments);
    };
    try { Object.defineProperty(guarded, 'name', { value: name }); } catch (_) { /* not configurable */ }
    try { stmt[name] = guarded; } catch (_) { /* read-only method */ }
  }
  return stmt;
}

/**
 * Is this a statement that will be run later, rather than the result of the query?
 * `execute` alone is also a driver-internal command object, so it only counts for prepare().
 */
function isStatement(out, name) {
  return typeof out.run === 'function' || typeof out.get === 'function' || typeof out.all === 'function' || (name === 'prepare' && typeof out.execute === 'function');
}

/** The object knex, and knex-like builders, send finished SQL to. */
function knexClientOf(o) {
  try {
    const c = o.client;
    if (c !== null && c !== undefined && typeof c === 'object' && typeof c.query === 'function' && (typeof c._query === 'function' || c.config !== undefined)) return c;
  } catch (_) { /* a getter threw */ }
  return null;
}

/**
 * Guard the knex client object: every builder chain, raw or not, ends in client.query(connection, obj),
 * where obj carries the SQL text and its bindings.
 */
function protectKnexClient(guard, target, opts) {
  if (target === null || (typeof target !== 'object' && typeof target !== 'function')) return null;
  if (target[PROTECTED] === true) return target;
  try { Object.defineProperty(target, PROTECTED, { value: true, enumerable: false, configurable: true }); } catch (_) { return target; }
  let dialect = opts.dialect || null;
  if (dialect === null) { try { dialect = target.config && typeof target.config.client === 'string' ? target.config.client.toLowerCase() : (typeof target.dialect === 'string' ? target.dialect.toLowerCase() : null); } catch (_) { dialect = null; } }
  for (const name of KNEX_METHODS) {
    const orig = target[name];
    if (typeof orig !== 'function') continue;
    const guarded = function ironwallKnexQuery() {
      let text = null;
      let params;
      for (let i = 0; i < arguments.length && i < 3; i++) {
        const a = arguments[i];
        const t = sqlTextOf(a);
        if (t === null) continue;
        text = t;
        params = a !== null && typeof a === 'object' ? (a.bindings || a.values || a.params) : undefined;
        break;
      }
      if (text !== null) {
        const err = inspect(guard, text, dialect, params);
        if (err !== null) return refuse(err, arguments, false);
      }
      return orig.apply(this, arguments);
    };
    try { Object.defineProperty(guarded, 'name', { value: name }); } catch (_) { /* not configurable */ }
    try { target[name] = guarded; } catch (_) { /* read-only method */ }
  }
  return target;
}

function looksLikeClient(o) {
  if (o === null || (typeof o !== 'object' && typeof o !== 'function')) return false;
  for (let i = 0; i < 8; i++) if (typeof o[QUERY_METHODS[i]] === 'function') return true;
  return false;
}

/**
 * Guard a database client, pool or driver prototype.
 * Methods that take SQL text as their first argument are wrapped; connections handed out by a
 * pool are guarded as they are handed out.
 * @param {object} guard
 * @param {object} [client] omit to look for installed drivers and guard those
 * @param {object} [opts] { dialect, methods, style: 'sync' | 'async' }
 * @returns {object} the client
 */
function protectDb(guard, client, opts) {
  opts = opts || {};
  guard._enableRasp();
  guard.dbProtected = true;
  if (client === undefined || client === null) return protectInstalledDrivers(guard, opts);
  if (typeof client !== 'object' && typeof client !== 'function') throw new TypeError('ironwall: protectDb() needs a database client, pool or prototype');
  if (client[PROTECTED] === true) return client;
  try { Object.defineProperty(client, PROTECTED, { value: true, enumerable: false, configurable: true }); } catch (_) { return client; }
  const dialect = opts.dialect ? String(opts.dialect).toLowerCase() : detectDialect(client);
  if (opts.dialect && !DIALECTS[dialect]) throw new TypeError('ironwall: unknown SQL dialect "' + opts.dialect + '"');
  const methods = opts.methods || QUERY_METHODS;
  const syncStyle = opts.style === 'sync' || (opts.style !== 'async' && typeof client.prepare === 'function' && typeof client.query !== 'function' && typeof client.connect !== 'function');
  const child = Object.assign({}, opts, { dialect: dialect || undefined });
  let wrapped = 0;

  for (const name of methods) {
    const orig = client[name];
    if (typeof orig !== 'function') continue;
    wrapped++;
    const sync = syncStyle || SYNC_METHODS.has(name);
    client[name] = function ironwallQuery() {
      const first = arguments[0];
      const sql = sqlTextOf(first);
      let params;
      if (sql !== null) {
        params = paramsOf(first, arguments[1]);
        const err = inspect(guard, sql, dialect, params);
        if (err !== null) return refuse(err, arguments, sync);
      }
      const out = orig.apply(this, arguments);
      // A prepared statement or builder handed back carries that same SQL text, and may be run later -
      // under a different request, or under one when it was built without any.
      if (sql !== null && out !== null && out !== undefined && typeof out === 'object') {
        if (isStatement(out, name)) return wrapStatement(guard, out, sql, dialect, sync, params, guard._current());
        if (typeof out.then === 'function' && name === 'prepare') { const origin = guard._current(); return out.then((stmt) => (stmt !== null && typeof stmt === 'object' && isStatement(stmt, name) ? wrapStatement(guard, stmt, sql, dialect, sync, params, origin) : stmt)); }
      }
      return out;
    };
  }

  const knexClient = knexClientOf(client);
  if (knexClient !== null) { protectKnexClient(guard, knexClient, child); wrapped++; }

  for (const name of HANDOUT_METHODS) {
    const orig = client[name];
    if (typeof orig !== 'function') continue;
    client[name] = function ironwallHandout() {
      const args = Array.prototype.slice.call(arguments);
      for (let i = 0; i < args.length; i++) {
        const fn = args[i];
        if (typeof fn !== 'function') continue;
        const handed = function () {
          for (let k = 0; k < arguments.length; k++) if (looksLikeClient(arguments[k])) protectDb(guard, arguments[k], child);
          return fn.apply(this, arguments);
        };
        args[i] = handed;
      }
      const out = orig.apply(this, args);
      if (out !== null && out !== undefined) {
        if (typeof out.then === 'function' && !looksLikeClient(out)) {
          return out.then((value) => { if (looksLikeClient(value)) protectDb(guard, value, child); return value; });
        }
        if (looksLikeClient(out)) protectDb(guard, out, child);
      }
      return out;
    };
  }
  if (wrapped === 0) guard._warnOnce('db:' + (client.constructor && client.constructor.name), 'protectDb(): no query methods found on the object that was passed; nothing is guarded');
  return client;
}

/** Look for database drivers the application has installed and guard their shared prototypes. */
function protectInstalledDrivers(guard, opts) {
  const { createRequire } = require('module');
  const path = require('path');
  const roots = [];
  if (require.main && require.main.filename) roots.push(require.main.filename);
  roots.push(path.join(process.cwd(), 'noop.js'));
  const load = (id) => {
    for (const root of roots) {
      try { return createRequire(root)(id); } catch (_) { /* not installed from here */ }
    }
    return null;
  };
  const found = [];
  const guardProto = (label, proto, dialect, style) => {
    if (proto && (typeof proto === 'object' || typeof proto === 'function')) { protectDb(guard, proto, Object.assign({}, opts, { dialect, style })); found.push(label); }
  };
  const pg = load('pg');
  if (pg) { guardProto('pg', pg.Client && pg.Client.prototype, 'postgres', 'async'); if (pg.Pool) guardProto('pg.Pool', pg.Pool.prototype, 'postgres', 'async'); }
  const mysql2 = load('mysql2');
  if (mysql2) {
    guardProto('mysql2', mysql2.Connection && mysql2.Connection.prototype, 'mysql', 'async');
    if (mysql2.Pool) guardProto('mysql2.Pool', mysql2.Pool.prototype, 'mysql', 'async');
    const promise = load('mysql2/promise');
    if (promise) { guardProto('mysql2/promise', promise.PromiseConnection && promise.PromiseConnection.prototype, 'mysql', 'async'); if (promise.PromisePool) guardProto('mysql2/promise.Pool', promise.PromisePool.prototype, 'mysql', 'async'); }
  }
  const mysql = load('mysql/lib/Connection');
  if (mysql) { guardProto('mysql', mysql.prototype, 'mysql', 'async'); const pool = load('mysql/lib/Pool'); if (pool) guardProto('mysql.Pool', pool.prototype, 'mysql', 'async'); }
  const better = load('better-sqlite3');
  if (better) guardProto('better-sqlite3', better.prototype, 'sqlite', 'sync');
  const sqlite3 = load('sqlite3');
  if (sqlite3 && sqlite3.Database) guardProto('sqlite3', sqlite3.Database.prototype, 'sqlite', 'async');
  let nodeSqlite = null;
  try { if (process.getBuiltinModule) nodeSqlite = process.getBuiltinModule('node:sqlite'); } catch (_) { nodeSqlite = null; }
  if (nodeSqlite && nodeSqlite.DatabaseSync) guardProto('node:sqlite', nodeSqlite.DatabaseSync.prototype, 'sqlite', 'sync');
  const mssql = load('mssql');
  if (mssql && mssql.Request) guardProto('mssql', mssql.Request.prototype, 'mssql', 'async');
  // Query builders and ORMs: the SQL they generate never passes through the driver methods above
  // unchanged, so the place where they hand it over is guarded instead.
  const knexClient = load('knex/lib/client');
  if (knexClient && knexClient.prototype) { protectKnexClient(guard, knexClient.prototype, opts); found.push('knex'); }
  const seq = load('sequelize');
  if (seq) { const S = seq.Sequelize || seq; if (typeof S === 'function' && S.prototype) guardProto('sequelize', S.prototype, opts.dialect || null, 'async'); }
  const prisma = load('@prisma/client') || load('.prisma/client');
  if (prisma && typeof prisma.PrismaClient === 'function') guardProto('prisma', prisma.PrismaClient.prototype, opts.dialect || null, 'async');
  return found;
}

module.exports = { protectDb, checkCurrent, findInjection, tokenize, altersQuery, detectDialect, DIALECTS, PROTECTED };
