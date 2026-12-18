'use strict';

/**
 * What one caller does to a collection of objects over a session.
 *
 * A single request for /orders/1041 says nothing. The same caller asking for 1041, 1042,
 * 1043 ... or for four hundred different order ids in a minute, most of which the
 * application answers "not yours", is reading the whole table through the front door.
 * Only the status codes are needed for that: the response body is never read.
 */

const UUID_LIKE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_LIKE = /^[0-9a-f]{16,64}$/i;
const NUM_LIKE = /^\d{1,18}$/;

/** Query parameters that name an object the way a path segment would. */
const ID_PARAMS = new Set([
  'id', 'uid', 'uuid', 'guid', 'objectid', 'object_id', 'userid', 'user_id', 'accountid', 'account_id',
  'orderid', 'order_id', 'invoiceid', 'invoice_id', 'documentid', 'document_id', 'fileid', 'file_id',
  'customerid', 'customer_id', 'profileid', 'profile_id', 'ticketid', 'ticket_id', 'recordid', 'record_id'
]);

/**
 * The object a request names, if it names one.
 * @param {string} path decoded path
 * @param {object|null} query parsed query object, or null when the query is empty
 * @returns {{raw: string, num: number}|null} num is -1 when the identifier is not a number
 */
function objectId(path, query) {
  const parts = path.split('/');
  for (let i = parts.length - 1; i >= 0 && i >= parts.length - 3; i--) {
    const p = parts[i];
    if (p.length === 0 || p.length > 64) continue;
    if (NUM_LIKE.test(p)) return { raw: p, num: Number(p) };
    if (UUID_LIKE.test(p) || HEX_LIKE.test(p)) return { raw: p.toLowerCase(), num: -1 };
  }
  if (query !== null) {
    for (const k of Object.keys(query)) {
      if (k.length > 20 || !ID_PARAMS.has(k.toLowerCase())) continue;
      const v = query[k];
      if (typeof v !== 'string' || v.length === 0 || v.length > 64) continue;
      if (NUM_LIKE.test(v)) return { raw: v, num: Number(v) };
      if (UUID_LIKE.test(v) || HEX_LIKE.test(v)) return { raw: v.toLowerCase(), num: -1 };
    }
  }
  return null;
}

/**
 * Per caller and route: which objects were asked for, whether they came in a run, and how
 * the application answered. Bounded in entries and in identifiers per entry; an entry older
 * than the window starts again.
 */
class AccessTracker {
  /**
   * @param {{windowMs: number, distinct: number, run: number, misses: number, errors: number, maxKeys: number}} opts
   */
  constructor(opts) {
    this.o = opts;
    this.routes = new Map(); // caller|route -> { at, ids: Set, run, lastNum, dir, reported }
    this.callers = new Map(); // caller -> { at, misses, errors, anomalies, reported }
  }

  /**
   * Record that a caller asked for an object.
   * @returns {{distinct: number, run: number, misses: number}}
   */
  touch(callerKey, routeKey, id, now) {
    const key = callerKey + '|' + routeKey;
    let e = this.routes.get(key);
    if (e === undefined || now - e.at > this.o.windowMs) {
      if (e === undefined && this.routes.size >= this.o.maxKeys && !this._room(this.routes, now)) {
        return { distinct: 0, run: 0, misses: 0 };
      }
      e = { at: now, ids: new Set(), run: 0, lastNum: -1, dir: 0, reported: 0 };
      this.routes.set(key, e);
    }
    e.at = now;
    if (e.ids.size < 4096) e.ids.add(id.raw);
    if (id.num >= 0) {
      if (e.lastNum >= 0) {
        const delta = id.num - e.lastNum;
        const dir = delta > 0 ? 1 : delta < 0 ? -1 : 0;
        if (dir !== 0 && Math.abs(delta) <= 3 && (e.dir === 0 || e.dir === dir)) { e.dir = dir; e.run++; } else { e.dir = dir; e.run = 1; }
      } else e.run = 1;
      e.lastNum = id.num;
    }
    const c = this.callers.get(callerKey);
    const misses = c === undefined || now - c.at > this.o.windowMs ? 0 : c.misses;
    return { distinct: e.ids.size, run: e.run, misses, entry: e };
  }

  /** Record how the application answered a caller: only the status is used. */
  answered(callerKey, status, unexpected, now) {
    if (status < 400 && !unexpected) return;
    let c = this.callers.get(callerKey);
    if (c === undefined || now - c.at > this.o.windowMs) {
      if (c === undefined && this.callers.size >= this.o.maxKeys && !this._room(this.callers, now)) return;
      c = { at: now, misses: 0, errors: 0, anomalies: 0, reported: 0 };
      this.callers.set(callerKey, c);
    }
    c.at = now;
    if (status === 401 || status === 403 || status === 404 || status === 410) c.misses++;
    if (status >= 400) c.errors++;
    if (unexpected) c.anomalies++;
  }

  caller(callerKey, now) {
    const c = this.callers.get(callerKey);
    if (c === undefined || now - c.at > this.o.windowMs) return null;
    return c;
  }

  sweep(now) {
    const cut = this.o.windowMs * 2;
    for (const [k, e] of this.routes) if (now - e.at > cut) this.routes.delete(k);
    for (const [k, e] of this.callers) if (now - e.at > cut) this.callers.delete(k);
  }

  _room(map, now) {
    const before = map.size;
    const cut = this.o.windowMs;
    for (const [k, e] of map) if (now - e.at > cut) map.delete(k);
    if (map.size < before) return true;
    const first = map.keys().next();
    if (first.done) return false;
    map.delete(first.value);
    return true;
  }
}

module.exports = { AccessTracker, objectId, ID_PARAMS };
