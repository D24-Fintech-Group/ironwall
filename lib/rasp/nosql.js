'use strict';

/**
 * Query-time NoSQL (MongoDB) injection guard.
 *
 * A MongoDB query is a document, not text, so injection does not look like a
 * broken string: it looks like a value that the application expected to be a
 * name or a number arriving as `{"$ne": null}`, an operator whose name came out
 * of the request, or JavaScript (`$where`, `$function`) built from request text.
 *
 * The guard walks the filter, update or pipeline that is about to run and asks
 * one question per node: did this operator - its name, its JavaScript or its
 * target collection - come in with the request being handled? Operators the
 * application wrote itself, and request values used as plain data, pass.
 */

const { inputsOf, findIn } = require('./inputs');
const { IronwallError, activeContext } = require('../guard');

const PROTECTED = Symbol.for('ironwall.nosql');

const MAX_NODES = 5000;
const MAX_DEPTH = 32;
const MAX_REGEX = 256;
const MAX_CODE = 8192;
const MAX_OPERATOR = 40;
// Request values are indexed lower-cased, and every MongoDB operator is "$" and letters, so a
// lower-case token is the whole alphabet this needs.
const OPERATOR_IN_VALUE = /\$[a-z][a-z0-9]{0,38}/g;
const MAX_OPERATOR_NAMES = 512;
const CONTROL = /[\u0000-\u001f\u007f]/g;

// (a+)+ , (a|a)* and relatives: the patterns that make a regular expression engine run away.
const NESTED_QUANT = /\([^()]{0,120}(?:[*+]|\|)[^()]{0,24}\)\s{0,4}(?:[*+]|\{\d{1,6},\d{0,6}\})/;
const JS_LOOKING = /function\s{0,4}\(|=>|\bthis\.|\bemit\s{0,4}\(/;

const JS_OPS = new Set(['$where', '$function', '$accumulator', '$expr']);
const CODE_FIELDS = ['body', 'code', 'init', 'accumulate', 'merge', 'finalize', 'map', 'reduce'];
// Compared against a lower-cased key, so the names are spelled that way here.
const TARGET_OPS = new Set(['$lookup', '$graphlookup', '$unionwith', '$merge', '$out']);
const TARGET_FIELDS = ['from', 'coll', 'into', 'db'];
// Keys of the mapReduce command, which carries JavaScript without a "$" in sight.
const JS_FIELDS = new Set(['map', 'reduce', 'finalize', 'mapreduce']);

/**
 * Every "$name" that appears anywhere in the request values, worked out once per request.
 *
 * This replaces joining the values into one capped string and searching it once per key. The
 * cap was a hiding place: 64 kB of padding parameters in front of the value that carried the
 * operator put that value outside the haystack entirely. One pass over every value costs about
 * what one search of the joined string cost, leaves nothing out, and turns each later lookup
 * into a set membership test rather than another scan.
 */
function operatorNames(idx) {
  if (idx.nosqlOps !== undefined && idx.nosqlOpCount === idx.list.length) return idx.nosqlOps;
  const set = idx.nosqlOps === undefined ? new Set() : idx.nosqlOps;
  for (let i = idx.nosqlOpCount || 0; i < idx.list.length && set.size < MAX_OPERATOR_NAMES; i++) {
    const v = idx.list[i];
    if (v.indexOf('$') === -1) continue;
    OPERATOR_IN_VALUE.lastIndex = 0;
    let m;
    while ((m = OPERATOR_IN_VALUE.exec(v)) !== null) {
      set.add(m[0]);
      if (set.size >= MAX_OPERATOR_NAMES) break;
    }
  }
  idx.nosqlOps = set;
  idx.nosqlOpCount = idx.list.length;
  return set;
}

/** Did the name of this operator arrive with the request, as a field name or as a value? */
function fromRequest(idx, key) {
  const k = key.toLowerCase();
  if (idx.seen.has(k)) return true;
  if (k.length > MAX_OPERATOR) return false;
  return operatorNames(idx).has(k);
}

/** @returns {string|null} the request value found inside `text` */
function textFromRequest(idx, text, minLen) {
  if (typeof text !== 'string' || text.length < minLen) return null;
  const hay = text.length > MAX_CODE ? text.slice(0, MAX_CODE).toLowerCase() : text.toLowerCase();
  let hit = null;
  findIn(idx, hay, minLen, (value) => { hit = value; return true; });
  return hit;
}

function hit(id, what, culprit) {
  return { id, detail: what + ': ' + String(culprit).slice(0, 100) };
}

/** The JavaScript an operator carries, whether it is a string, a function or a BSON Code value. */
function codeOf(value) {
  if (typeof value === 'string') return value;
  if (typeof value === 'function') { try { return Function.prototype.toString.call(value).slice(0, MAX_CODE); } catch (_) { return null; } }
  if (value !== null && typeof value === 'object' && typeof value.code === 'string') return value.code;
  return null;
}

function jsHit(idx, value, where) {
  const code = codeOf(value);
  if (code === null) return null;
  const culprit = textFromRequest(idx, code, 2);
  return culprit === null ? null : hit('nosql.js-injection', 'request value inside ' + where + ' JavaScript', culprit);
}

/** A regular expression is only a problem when the request wrote the pattern, and then only when it can hang the server. */
function regexHit(idx, pattern, where) {
  const src = pattern instanceof RegExp ? pattern.source : pattern;
  if (typeof src !== 'string' || src.length === 0) return null;
  const culprit = textFromRequest(idx, src, 2);
  if (culprit === null) return null;
  if (src.length > MAX_REGEX || NESTED_QUANT.test(src)) return hit('nosql.regex-dos', 'request value builds a runaway ' + where + ' pattern', culprit);
  return null;
}

function targetHit(idx, value, op, depth) {
  if (typeof value === 'string') {
    const culprit = textFromRequest(idx, value, 3);
    return culprit === null ? null : hit('nosql.pipeline-target', 'request value names the ' + op + ' target', culprit);
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  for (let i = 0; i < TARGET_FIELDS.length; i++) {
    const v = value[TARGET_FIELDS[i]];
    if (typeof v === 'string') {
      const culprit = textFromRequest(idx, v, 3);
      if (culprit !== null) return hit('nosql.pipeline-target', 'request value names the ' + op + ' target', culprit);
    } else if (depth < 2 && v !== null && typeof v === 'object' && !Array.isArray(v)) {
      // "$merge: { into: { db, coll } }"
      const h = targetHit(idx, v, op, depth + 1);
      if (h !== null) return h;
    }
  }
  return null;
}

/** An operator the application did not write, or one whose payload the request filled in. */
function operatorHit(idx, key, value) {
  if (fromRequest(idx, key)) return hit('nosql.operator-injection', 'query operator from request input', key);
  const lower = key.toLowerCase();
  if (JS_OPS.has(lower)) {
    const direct = jsHit(idx, value, key);
    if (direct !== null) return direct;
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      for (let i = 0; i < CODE_FIELDS.length; i++) {
        const f = value[CODE_FIELDS[i]];
        if (f === undefined) continue;
        const h = jsHit(idx, f, key);
        if (h !== null) return h;
      }
    }
    return null;
  }
  if (lower === '$regex') return regexHit(idx, value, '$regex');
  if (TARGET_OPS.has(lower)) return targetHit(idx, value, key, 0);
  return null;
}

/** Values the walk must not descend into: binary data, dates, BSON wrappers and thenables. */
function opaque(v) {
  if (Buffer.isBuffer(v) || v instanceof Date) return true;
  if (v._bsontype !== undefined) return true;
  return typeof v.then === 'function';
}

/**
 * Walk a filter, update document or aggregation pipeline.
 * @param {*} doc the document about to be handed to the driver
 * @param {object} idx request values, from inputsOf()
 * @returns {{id: string, detail: string}|null}
 */
function checkFilter(doc, idx) {
  if (doc === null || typeof doc !== 'object' || idx.list.length === 0) return null;
  const nodes = [doc];
  const depths = [0];
  let seen = 0;
  while (nodes.length > 0) {
    const node = nodes.pop();
    const depth = depths.pop();
    if (++seen > MAX_NODES || depth > MAX_DEPTH) return null;
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        const el = node[i];
        if (el !== null && typeof el === 'object' && !opaque(el)) { nodes.push(el); depths.push(depth + 1); }
      }
      continue;
    }
    const keys = Object.keys(node);
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      let val;
      try { val = node[key]; } catch (_) { continue; } // a getter threw: nothing to inspect
      if (key.charCodeAt(0) === 36) {
        const h = operatorHit(idx, key, val);
        if (h !== null) return h;
      } else if (JS_FIELDS.has(key.toLowerCase()) && typeof val === 'string' && JS_LOOKING.test(val)) {
        const h = jsHit(idx, val, key);
        if (h !== null) return h;
      }
      if (val === null || typeof val !== 'object') continue;
      if (val instanceof RegExp) {
        const h = regexHit(idx, val, key);
        if (h !== null) return h;
        continue;
      }
      if (opaque(val)) continue;
      nodes.push(val);
      depths.push(depth + 1);
    }
  }
  return null;
}

/**
 * Check a query document by hand, with or without a request to compare it with.
 * Never throws and reports nothing: it is the helper for code that wants the answer itself.
 * @param {*} doc filter, update document or pipeline
 * @param {object} [opts] { inputs: string[] } untrusted values; the current request's values when left out
 * @returns {{ok: boolean, id: string|null, detail: string|null}}
 */
function checkQuery(doc, opts) {
  try {
    let idx;
    if (opts && Array.isArray(opts.inputs)) idx = inputsOf({ path: '', pathDecoded: '', inputs: opts.inputs, inputIndex: null });
    else {
      const active = activeContext();
      if (active === null) return { ok: true, id: null, detail: null };
      idx = inputsOf(active.ctx);
    }
    const h = checkFilter(doc, idx);
    return h === null ? { ok: true, id: null, detail: null } : { ok: false, id: h.id, detail: h.detail };
  } catch (_) {
    return { ok: true, id: null, detail: null }; // a query that cannot be walked is not evidence of an attack
  }
}

/**
 * Check a document in the context of the request being handled, and report what is found.
 * @returns {IronwallError|null} the error to raise when the query must not run
 */
function inspect(guard, args, name, monitor) {
  const ctx = guard._current();
  if (ctx === null) return null;
  let h = null;
  try {
    const idx = inputsOf(ctx);
    if (idx.list.length === 0) return null;
    const n = args.length < 2 ? args.length : 2;
    for (let i = 0; i < n && h === null; i++) {
      const a = args[i];
      if (a !== null && typeof a === 'object') h = checkFilter(a, idx);
      else if (name === 'mapReduce') h = jsHit(idx, a, name);
    }
  } catch (e) { guard._internalError(e, 'nosql'); return null; }
  if (h === null) return null;
  // In monitor mode the finding is reported and the query runs.
  if (monitor) { guard._report(ctx, { id: h.id, status: 0, strikes: 0, detail: h.detail.replace(CONTROL, ' ').slice(0, 160) }, false); return null; }
  return guard._sinkViolation(h.id, h.detail, 5, ctx) ? new IronwallError(h.id) : null;
}

const QUERY_METHODS = ['find', 'findOne', 'findOneAndUpdate', 'findOneAndDelete', 'findOneAndReplace', 'findAndModify',
  'updateOne', 'updateMany', 'update', 'replaceOne', 'deleteOne', 'deleteMany', 'remove',
  'count', 'countDocuments', 'distinct', 'aggregate', 'bulkWrite', 'watch', 'mapReduce', 'command', 'exists',
  'findById', 'findByIdAndUpdate', 'findByIdAndDelete', 'findByIdAndRemove', 'where'];
const HANDOUT_METHODS = ['db', 'collection', 'collections', 'model'];

/**
 * Guard a MongoDB client, database, collection, Mongoose model or driver prototype.
 * Methods that take a query document are wrapped; databases and collections handed out later
 * are guarded as they are handed out.
 * @param {object} guard
 * @param {object|Function} [client] omit to look for installed drivers and guard their prototypes
 * @param {object} [opts] { mode: 'block' | 'monitor', methods: string[] }
 * @returns {object|Function|string[]} the client, or the list of drivers that were found
 */
function protectMongo(guard, client, opts) {
  opts = opts || {};
  guard._enableRasp();
  guard.dbProtected = true;
  if (client === undefined || client === null) return protectInstalledDrivers(guard, opts);
  if (typeof client !== 'object' && typeof client !== 'function') throw new TypeError('ironwall: protectMongo() needs a MongoDB client, database, collection, model or prototype');
  if (client[PROTECTED] === true) return client;
  try { Object.defineProperty(client, PROTECTED, { value: true, enumerable: false, configurable: true }); } catch (_) { return client; }
  const monitor = opts.mode === 'monitor';
  const methods = opts.methods || QUERY_METHODS;
  const child = opts.quiet === true ? opts : Object.assign({}, opts, { quiet: true });
  let wrapped = 0;

  for (const name of methods) {
    const orig = client[name];
    if (typeof orig !== 'function') continue;
    const guarded = function ironwallMongo() {
      const err = inspect(guard, arguments, name, monitor);
      if (err !== null) {
        const last = arguments.length > 0 ? arguments[arguments.length - 1] : undefined;
        if (typeof last === 'function') { process.nextTick(last, err); return undefined; }
        throw err;
      }
      return orig.apply(this, arguments);
    };
    copyOwn(orig, guarded, name);
    try { client[name] = guarded; wrapped++; } catch (_) { /* read-only method */ }
  }

  for (const name of HANDOUT_METHODS) {
    const orig = client[name];
    if (typeof orig !== 'function') continue;
    const handout = function ironwallMongoHandout() {
      const out = orig.apply(this, arguments);
      if (out === null || out === undefined) return out;
      if (typeof out.then === 'function') return out.then((value) => { protectHanded(guard, value, child); return value; });
      protectHanded(guard, out, child);
      return out;
    };
    copyOwn(orig, handout, name);
    try { client[name] = handout; wrapped++; } catch (_) { /* read-only method */ }
  }

  if (wrapped === 0 && opts.quiet !== true) guard._warnOnce('mongo:' + (client.constructor && client.constructor.name), 'protectMongo(): no query methods found on the object that was passed; nothing is guarded');
  return client;
}

function copyOwn(orig, wrapper, name) {
  try { Object.defineProperty(wrapper, 'name', { value: name }); } catch (_) { /* not configurable */ }
  for (const key of Reflect.ownKeys(orig)) {
    if (key === 'name' || key === 'length' || key === 'prototype') continue;
    try { Object.defineProperty(wrapper, key, Object.getOwnPropertyDescriptor(orig, key)); } catch (_) { /* not copyable */ }
  }
}

function protectHanded(guard, out, opts) {
  if (out === null || out === undefined) return;
  if (Array.isArray(out)) {
    for (let i = 0; i < out.length && i < 64; i++) { const o = out[i]; if (o !== null && (typeof o === 'object' || typeof o === 'function')) protectMongo(guard, o, opts); }
    return;
  }
  if (typeof out === 'object' || typeof out === 'function') protectMongo(guard, out, opts);
}

/** Look for MongoDB drivers the application has installed and guard their shared prototypes. */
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
  // A driver the application has already loaded is in the cache, whether or not it resolves from here.
  const cached = (name, looksRight) => {
    const cache = require.cache;
    for (const key of Object.keys(cache)) {
      if (key.indexOf(path.sep + name + path.sep) === -1) continue;
      let exports = null;
      try { const m = cache[key]; exports = m === null || m === undefined ? null : m.exports; } catch (_) { exports = null; }
      if (exports === null || (typeof exports !== 'object' && typeof exports !== 'function')) continue;
      try { if (looksRight(exports)) return exports; } catch (_) { /* a getter threw */ }
    }
    return null;
  };
  const found = [];
  const guardProto = (label, target) => {
    if (target === null || target === undefined || (typeof target !== 'object' && typeof target !== 'function')) return;
    protectMongo(guard, target, Object.assign({}, opts, { quiet: true }));
    found.push(label);
  };

  const mongodb = load('mongodb') || cached('mongodb', (e) => e.Collection !== undefined && (e.Db !== undefined || e.MongoClient !== undefined));
  if (mongodb) {
    guardProto('mongodb.Collection', mongodb.Collection && mongodb.Collection.prototype);
    guardProto('mongodb.Db', mongodb.Db && mongodb.Db.prototype);
    guardProto('mongodb.MongoClient', mongodb.MongoClient && mongodb.MongoClient.prototype);
  }
  const mongoose = load('mongoose') || cached('mongoose', (e) => e.Query !== undefined && (e.Model !== undefined || e.Schema !== undefined));
  if (mongoose) {
    guardProto('mongoose.Model', mongoose.Model);
    guardProto('mongoose.Query', mongoose.Query && mongoose.Query.prototype);
    guardProto('mongoose.Collection', mongoose.Collection && mongoose.Collection.prototype);
  }
  if (found.length === 0) guard._warnOnce('mongo-drivers', 'protectMongo(): no MongoDB driver was found; pass the client, database, collection or model to guard it');
  return found;
}

module.exports = { protectMongo, checkQuery, checkFilter, PROTECTED };
