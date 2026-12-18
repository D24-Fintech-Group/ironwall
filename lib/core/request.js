'use strict';

/**
 * What every check asks of a request, worked out once per request and only when asked.
 *
 * Nothing here trusts the client: the device and session identifiers are keyed hashes of
 * what it sent, made with the deployment's own secret, so they are stable for one client on
 * one installation and say nothing to anybody who reads this file.
 */

const crypto = require('node:crypto');

const STATE_CHANGING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const SESSION_COOKIE = /^(?:__host-|__secure-)?[\w.-]{0,40}(?:sess|sid|token|auth|jwt|login|remember|connect\.sid)[\w.-]{0,40}$/i;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEXISH = /^[0-9a-f]{16,}$/i;
const NUMERIC = /^\d+$/;
const OPAQUE = /^[A-Za-z0-9_-]{20,}$/;

/** One header value as a string (the first, when a header came more than once). */
function header(ctx, name) {
  const v = ctx.req.headers[name];
  if (v === undefined) return undefined;
  return Array.isArray(v) ? String(v[0]) : String(v);
}

/** Every value a header came with. */
function headerAll(ctx, name) {
  const v = ctx.req.headers[name];
  if (v === undefined) return [];
  return Array.isArray(v) ? v.map(String) : [String(v)];
}

/** The request's cookies as a Map of name to value. Parsed once. */
function cookies(ctx) {
  if (ctx.cookieMap !== undefined) return ctx.cookieMap;
  const map = new Map();
  const raw = ctx.req.headers.cookie;
  if (typeof raw === 'string') {
    let start = 0;
    const n = raw.length;
    while (start < n && map.size < 200) {
      let end = raw.indexOf(';', start);
      if (end === -1) end = n;
      const eq = raw.indexOf('=', start);
      if (eq !== -1 && eq < end) {
        const name = raw.slice(start, eq).trim();
        let value = raw.slice(eq + 1, end).trim();
        if (value.length > 1 && value.charCodeAt(0) === 34 && value.charCodeAt(value.length - 1) === 34) value = value.slice(1, -1);
        if (name.length !== 0 && !map.has(name)) map.set(name, value);
      }
      start = end + 1;
    }
  }
  ctx.cookieMap = map;
  return map;
}

/** "a=1&b=2&b=3" as { a: '1', b: ['2', '3'] }, on an object with no prototype. */
function formObject(text) {
  const out = Object.create(null);
  if (typeof text !== 'string' || text.length === 0) return out;
  let count = 0;
  for (const pair of text.split('&')) {
    if (pair.length === 0) continue;
    if (++count > 2000) break;
    const eq = pair.indexOf('=');
    let name;
    let value;
    try {
      name = decodeURIComponent((eq === -1 ? pair : pair.slice(0, eq)).replace(/\+/g, ' '));
      value = eq === -1 ? '' : decodeURIComponent(pair.slice(eq + 1).replace(/\+/g, ' '));
    } catch (_) { continue; }
    if (name in out) {
      if (Array.isArray(out[name])) out[name].push(value); else out[name] = [out[name], value];
    } else out[name] = value;
  }
  return out;
}

/** The body as an object, whichever way it arrived. null when it is not key-value data. */
function bodyObject(data, kind) {
  if (kind === 'form') return typeof data === 'string' ? formObject(data) : (data !== null && typeof data === 'object' ? data : null);
  if (kind === 'json') return data !== null && typeof data === 'object' ? data : null;
  return null;
}

/** The query string as an object. Parsed once. */
function queryObject(ctx) {
  if (ctx.queryMap === undefined) ctx.queryMap = formObject(ctx.query);
  return ctx.queryMap;
}

function hmac(guard, text) {
  return crypto.createHmac('sha256', guard.cfg.secret).update(text).digest('hex').slice(0, 24);
}

/**
 * An identifier for the client software and its settings, as far as the server can see
 * them. Many people share one address; few of them share this as well.
 */
function device(guard, ctx) {
  if (ctx.deviceId !== undefined) return ctx.deviceId;
  const h = ctx.req.headers;
  ctx.deviceId = hmac(guard, 'device\n' + (h['user-agent'] || '') + '\n' + (h['accept-language'] || '') + '\n' + (h['accept-encoding'] || '') + '\n' +
    (h['sec-ch-ua'] || '') + '\n' + (h['sec-ch-ua-platform'] || '') + '\n' + (h['sec-ch-ua-mobile'] || ''));
  return ctx.deviceId;
}

/** An identifier for the session or credential the request carries, or '' when it carries none. */
function session(guard, ctx) {
  if (ctx.sessionId !== undefined) return ctx.sessionId;
  let material = '';
  const auth = ctx.req.headers.authorization;
  if (typeof auth === 'string' && auth.length !== 0) material = auth;
  else {
    for (const [name, value] of cookies(ctx)) {
      if (SESSION_COOKIE.test(name) && value.length >= 8) { material = name + '=' + value; break; }
    }
  }
  ctx.sessionId = material === '' ? '' : hmac(guard, 'session\n' + material);
  return ctx.sessionId;
}

/**
 * Who the application says the caller is: { user, tenant, plan, verified, staff } from the
 * `identify` option, or what a sign-in library left on the request. null when nobody knows.
 */
function identity(guard, ctx) {
  if (ctx.identity !== undefined) return ctx.identity;
  let who = null;
  const req = ctx.req;
  if (guard.cfg.identify !== null) {
    try { who = guard.cfg.identify(req) || null; } catch (e) { guard._internalError(e, 'identify'); }
  }
  if (who === null && req.user !== undefined && req.user !== null) {
    // passport and most session libraries
    const u = req.user;
    const id = typeof u === 'object' ? (u.id !== undefined ? u.id : (u._id !== undefined ? u._id : u.sub)) : u;
    if (id !== undefined && id !== null) who = { user: String(id) };
  }
  if (who !== null && typeof who === 'object') {
    who = {
      user: who.user === undefined || who.user === null ? '' : String(who.user),
      tenant: who.tenant === undefined || who.tenant === null ? '' : String(who.tenant),
      plan: who.plan === undefined ? '' : String(who.plan),
      verified: who.verified === true, staff: who.staff === true,
      since: typeof who.since === 'number' ? who.since : 0
    };
    if (who.user === '') who = null;
  } else who = null;
  ctx.identity = who;
  return who;
}

/** The key limits are counted by: the address block and the device together. */
function clientKey(guard, ctx) {
  return ctx.ipKey + '|' + device(guard, ctx);
}

/** The key limits are counted by for a signed-in caller: the account, so that an office behind one address is not one client. */
function actorKey(guard, ctx) {
  const who = identity(guard, ctx);
  return who !== null ? 'u:' + who.user : clientKey(guard, ctx);
}

function wantsHtml(ctx) {
  const accept = ctx.req.headers.accept;
  return typeof accept === 'string' && accept.indexOf('text/html') !== -1;
}

function isStateChanging(method) { return STATE_CHANGING.has(method); }

/**
 * The route a request belongs to, with the parts that are identifiers taken out:
 * "GET /users/42/orders/8f14e45f-ceea-467f-a0e6-3f2c1d4b5a69" -> "GET /users/:n/orders/:uuid".
 * What is learned about a route is learned under this name.
 */
function routeKey(ctx) {
  if (ctx.routeKey !== undefined) return ctx.routeKey;
  const parts = ctx.pathLower.split('/');
  for (let i = 0; i < parts.length && i < 24; i++) {
    const p = parts[i];
    if (p.length === 0) continue;
    if (NUMERIC.test(p)) parts[i] = ':n';
    else if (UUID.test(p)) parts[i] = ':uuid';
    else if (HEXISH.test(p)) parts[i] = ':hex';
    else if (p.length >= 20 && OPAQUE.test(ctx.pathDecoded.split('/')[i] || p) && /\d/.test(p)) parts[i] = ':id';
  }
  ctx.routeKey = (ctx.upgrade ? 'WS' : ctx.req.method) + ' ' + (parts.slice(0, 24).join('/') || '/');
  return ctx.routeKey;
}

/** Constant-time comparison of two strings or buffers. */
function sameSecret(a, b) {
  const x = Buffer.isBuffer(a) ? a : Buffer.from(String(a));
  const y = Buffer.isBuffer(b) ? b : Buffer.from(String(b));
  // Compare digests so that neither the length nor the content shows in the timing.
  const hx = crypto.createHash('sha256').update(x).digest();
  const hy = crypto.createHash('sha256').update(y).digest();
  return crypto.timingSafeEqual(hx, hy) && x.length === y.length;
}

module.exports = {
  header, headerAll, cookies, formObject, bodyObject, queryObject, device, session, identity, clientKey, actorKey,
  wantsHtml, isStateChanging, routeKey, sameSecret, hmac, SESSION_COOKIE
};
