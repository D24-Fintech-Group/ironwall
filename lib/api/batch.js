'use strict';

/**
 * Requests that carry other requests.
 *
 * A batch endpoint, a JSON-RPC array or a GraphQL batch is one HTTP request as far as every
 * rate limit is concerned, and a hundred operations as far as the application is concerned.
 * That is the cheapest way there is to multiply an attack by a hundred, so every item is
 * counted, the number of items per request is held to what the route has really seen, and
 * an application that knows how to authorise one item may do so here.
 */

/**
 * Envelope fields a batch commonly travels in. Deliberately not "items" or "data": an order with
 * line items, a page of records and a list of events are ordinary request bodies, and counting
 * their elements as operations would throttle an application for doing what it is for.
 */
const ENVELOPES = ['operations', 'requests', 'batch', 'queries', 'mutations', 'calls', 'ops'];

/** Fields that make an element of a list a request in its own right rather than a record. */
function looksLikeOperation(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  if (typeof value.query === 'string' || value.extensions !== undefined) return true;      // GraphQL
  if (typeof value.jsonrpc === 'string') return true;                                       // JSON-RPC
  if (typeof value.method === 'string' && (value.params !== undefined || typeof value.url === 'string' || typeof value.path === 'string')) return true;
  if (typeof value.op === 'string' && (value.path !== undefined || value.value !== undefined)) return true; // JSON Patch, OData
  if (typeof value.action === 'string' && typeof value.resource === 'string') return true;
  return false;
}

/**
 * How many operations a parsed body carries, and of what kind.
 * @param {*} data parsed JSON body
 * @returns {{items: number, kind: string, list: Array|null}|null} null when it is one plain request
 */
function detect(data) {
  if (Array.isArray(data)) {
    if (data.length === 0) return null;
    const first = data[0];
    if (!looksLikeOperation(first)) return null;
    if (typeof first.query === 'string' || first.extensions !== undefined) return { items: data.length, kind: 'graphql', list: data };
    if (typeof first.jsonrpc === 'string' || (typeof first.method === 'string' && first.params !== undefined)) {
      return { items: data.length, kind: 'json-rpc', list: data };
    }
    return { items: data.length, kind: 'array', list: data };
  }
  if (data === null || typeof data !== 'object') return null;
  for (let i = 0; i < ENVELOPES.length; i++) {
    const list = data[ENVELOPES[i]];
    if (Array.isArray(list) && list.length > 1 && looksLikeOperation(list[0])) return { items: list.length, kind: ENVELOPES[i], list };
  }
  return null;
}

/**
 * Items one caller has submitted inside batches, within a window. Bounded by key count;
 * a key the table has no room for is counted as being at the limit, so that filling the
 * table does not buy an attacker an unmetered batch endpoint.
 */
class ItemBudget {
  constructor(windowMs, maxKeys) {
    this.windowMs = windowMs;
    this.maxKeys = maxKeys;
    this.map = new Map(); // key -> [windowStart, items]
  }

  /** @returns {number} items counted for this key in the current window, including these */
  add(key, items, now) {
    let e = this.map.get(key);
    if (e === undefined) {
      if (this.map.size >= this.maxKeys && !this._room(now)) return Number.MAX_SAFE_INTEGER;
      e = [now, 0];
      this.map.set(key, e);
    } else if (now - e[0] >= this.windowMs) {
      e[0] = now;
      e[1] = 0;
    }
    e[1] += items;
    return e[1];
  }

  /** Milliseconds until the window of a key starts again. */
  resetMs(key, now) {
    const e = this.map.get(key);
    if (e === undefined) return this.windowMs;
    const left = this.windowMs - (now - e[0]);
    return left > 0 ? left : this.windowMs;
  }

  sweep(now) {
    for (const [k, e] of this.map) if (now - e[0] >= this.windowMs) this.map.delete(k);
  }

  _room(now) {
    const before = this.map.size;
    this.sweep(now);
    if (this.map.size < before) return true;
    const first = this.map.keys().next();
    if (first.done) return false;
    this.map.delete(first.value);
    return true;
  }

  get size() { return this.map.size; }
}

module.exports = { detect, ItemBudget, ENVELOPES };
