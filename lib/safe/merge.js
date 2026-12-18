'use strict';

/**
 * Merging, assigning and parsing without prototype pollution.
 *
 * `Object.assign(user, req.body)`, a hand-written deep merge and `JSON.parse` followed by a
 * merge are the three ways a request turns `__proto__`, `constructor` or `prototype` into a
 * property of every object in the process. These helpers do the same work and refuse those
 * keys, at every depth, on both sides of the merge.
 *
 * They are pure: no state, no request context, nothing to configure.
 */

const UNSAFE = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_DEPTH = 32;

/** Keys that can reach Object.prototype through an ordinary merge or property walk. */
function isUnsafeKey(key) {
  return typeof key === 'string' ? UNSAFE.has(key) : false;
}

function plainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function copyValue(value, depth) {
  if (Array.isArray(value)) {
    if (depth >= MAX_DEPTH) return [];
    const out = new Array(value.length);
    for (let i = 0; i < value.length; i++) out[i] = copyValue(value[i], depth + 1);
    return out;
  }
  if (plainObject(value)) {
    if (depth >= MAX_DEPTH) return {};
    const out = {};
    for (const key of Object.keys(value)) {
      if (UNSAFE.has(key)) continue;
      out[key] = copyValue(value[key], depth + 1);
    }
    return out;
  }
  return value;
}

function mergeInto(target, source, depth) {
  for (const key of Object.keys(source)) {
    if (UNSAFE.has(key)) continue; // a request may not reach the prototype chain
    const value = source[key];
    if (depth < MAX_DEPTH && plainObject(value)) {
      const current = Object.prototype.hasOwnProperty.call(target, key) ? target[key] : undefined;
      if (plainObject(current)) { mergeInto(current, value, depth + 1); continue; }
      const fresh = {};
      mergeInto(fresh, value, depth + 1);
      target[key] = fresh;
      continue;
    }
    target[key] = copyValue(value, depth + 1);
  }
  return target;
}

/**
 * Deep merge of plain objects into `target`, skipping `__proto__`, `constructor` and
 * `prototype` at every depth. Arrays and class instances replace, they do not merge.
 * @param {object} target changed in place and returned
 * @param {...object} sources
 * @returns {object} target
 */
function safeMerge(target, ...sources) {
  if (target === null || typeof target !== 'object') throw new TypeError('ironwall: safeMerge() needs an object to merge into');
  for (const source of sources) {
    if (source === null || typeof source !== 'object') continue;
    mergeInto(target, source, 0);
  }
  return target;
}

/**
 * Shallow `Object.assign` that skips `__proto__`, `constructor` and `prototype`.
 * @param {object} target changed in place and returned
 * @param {...object} sources
 * @returns {object} target
 */
function safeAssign(target, ...sources) {
  if (target === null || typeof target !== 'object') throw new TypeError('ironwall: safeAssign() needs an object to assign to');
  for (const source of sources) {
    if (source === null || typeof source !== 'object') continue;
    for (const key of Object.keys(source)) {
      if (UNSAFE.has(key)) continue;
      target[key] = source[key];
    }
  }
  return target;
}

/**
 * Set one value at a dotted path, creating the objects on the way. A path that names
 * `__proto__`, `constructor` or `prototype` is refused.
 * @param {object} target
 * @param {string|string[]} path 'profile.address.city' or ['profile', 'address', 'city']
 * @param {*} value
 * @returns {object} target
 */
function safeSet(target, path, value) {
  if (target === null || typeof target !== 'object') throw new TypeError('ironwall: safeSet() needs an object');
  const parts = Array.isArray(path) ? path : String(path).split('.');
  if (parts.length === 0 || parts.length > MAX_DEPTH) throw new TypeError('ironwall: safeSet() needs a path of 1 to ' + MAX_DEPTH + ' parts');
  let node = target;
  for (let i = 0; i < parts.length - 1; i++) {
    const key = String(parts[i]);
    if (UNSAFE.has(key)) throw new TypeError('ironwall: "' + key + '" cannot be set');
    const next = Object.prototype.hasOwnProperty.call(node, key) ? node[key] : undefined;
    if (next === null || typeof next !== 'object') { node[key] = {}; node = node[key]; } else node = next;
  }
  const last = String(parts[parts.length - 1]);
  if (UNSAFE.has(last)) throw new TypeError('ironwall: "' + last + '" cannot be set');
  node[last] = value;
  return target;
}

/**
 * `JSON.parse` that cannot carry a prototype with it: `__proto__`, `constructor` and
 * `prototype` keys are dropped as the document is built, and the size and depth are bounded.
 * @param {string} text
 * @param {{maxBytes?: number, maxDepth?: number}} [opts]
 * @returns {*} the parsed value
 */
function safeJson(text, opts) {
  const o = opts || {};
  if (typeof text !== 'string') throw new TypeError('ironwall: safeJson() needs a string');
  const maxBytes = typeof o.maxBytes === 'number' ? o.maxBytes : 1048576;
  if (text.length > maxBytes) throw new RangeError('ironwall: JSON document is larger than ' + maxBytes + ' bytes');
  const maxDepth = typeof o.maxDepth === 'number' ? o.maxDepth : MAX_DEPTH;
  const parsed = JSON.parse(text, function (key, value) { return UNSAFE.has(key) ? undefined : value; });
  // The reviver cannot see how deep it is, so depth is checked once on the result.
  const stack = [{ value: parsed, depth: 0 }];
  while (stack.length !== 0) {
    const item = stack.pop();
    const v = item.value;
    if (v === null || typeof v !== 'object') continue;
    if (item.depth >= maxDepth) throw new RangeError('ironwall: JSON document is nested deeper than ' + maxDepth + ' levels');
    if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) stack.push({ value: v[i], depth: item.depth + 1 }); continue; }
    for (const key of Object.keys(v)) stack.push({ value: v[key], depth: item.depth + 1 });
  }
  return parsed;
}

module.exports = { safeMerge, safeAssign, safeSet, safeJson, isUnsafeKey, UNSAFE_KEYS: UNSAFE };
