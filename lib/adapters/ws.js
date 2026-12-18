'use strict';

/**
 * Adapter for the `ws` package (and servers with the same interface).
 *
 * Guards three things: the handshake (same checks as any HTTP request, plus a
 * cross-site origin check and a per-address connection cap), every inbound
 * message (size, rate, content), and the lifetime of the connection (it is
 * closed when its source gets banned).
 *
 * A server can be given its own settings: a chat socket and an admin socket on
 * the same process rarely want the same payload cap. Those settings are applied
 * by the adapter, on top of (never instead of) what the guard already enforces.
 */

const { WindowCounter, Gauge } = require('../ratelimit');
const { parseBytes, parseDuration, compileHostMatcher } = require('../util');
const { originAllowed } = require('../csrf');

const PROTECTED = Symbol.for('ironwall.ws');
const OPTION_KEYS = ['inspect', 'maxMessageBytes', 'messages', 'window', 'windowMs', 'maxConnectionsPerIp', 'origins', 'requireOrigin'];

/**
 * Per-server settings: what the server was given, falling back to the guard's own.
 * @param {object|null} base cfg.websocket
 * @param {object} [opts] per-server overrides
 * @returns {object|null} null when the server has nothing of its own to enforce
 */
function settings(base, opts) {
  if (opts === null || typeof opts !== 'object') return null;
  if (!OPTION_KEYS.some((k) => opts[k] !== undefined)) return null;
  const pick = (k, fallback) => (opts[k] === undefined ? fallback : opts[k]);
  const origins = pick('origins', null);
  const list = Array.isArray(origins) ? origins.map((o) => String(o).toLowerCase().replace(/\/$/, '')) : null;
  const hosts = list === null ? null : list.filter((o) => !o.includes('://'));
  return {
    inspect: pick('inspect', base === null ? true : base.inspect) !== false,
    maxMessageBytes: parseBytes(pick('maxMessageBytes', undefined), base === null ? 1048576 : base.maxMessageBytes),
    messages: Number(pick('messages', base === null ? 0 : base.messages)) || 0,
    windowMs: parseDuration(pick('window', opts.windowMs), base === null ? 10000 : base.windowMs),
    maxConnectionsPerIp: Number(pick('maxConnectionsPerIp', base === null ? 0 : base.maxConnectionsPerIp)) || 0,
    origins: list === null ? null : new Set(list.filter((o) => o.includes('://'))),
    hostMatch: hosts !== null && hosts.length ? compileHostMatcher(hosts) : null,
    requireOrigin: pick('requireOrigin', base === null ? false : base.requireOrigin) === true
  };
}

/**
 * The part of a server's own settings the adapter enforces itself: the payload cap,
 * the message rate, the connection cap and the handshake origin.
 */
class Policy {
  constructor(s) {
    this.s = s;
    this.rate = s.messages > 0 ? new WindowCounter(s.windowMs, 20000) : null;
    this.gauge = s.maxConnectionsPerIp > 0 ? new Gauge(20000) : null;
  }

  /** @returns {{code: number, reason: string}|null} */
  handshake(req) {
    const s = this.s;
    if (s.origins === null && !s.requireOrigin) return null;
    const origin = req && req.headers ? req.headers.origin : undefined;
    if (typeof origin !== 'string') return s.requireOrigin ? { code: 1008, reason: 'origin required' } : null;
    if (s.origins === null) return null;
    const host = String((req.headers.host || '')).toLowerCase();
    const ctx = { hostHeader: host, host: host.replace(/:\d{1,5}$/, '') };
    if (origin === 'null' || !originAllowed(origin, ctx, { origins: s.origins, hostMatch: s.hostMatch })) return { code: 1008, reason: 'cross-site origin' };
    return null;
  }

  /** @returns {{code: number, reason: string}|null} */
  open(conn) {
    if (this.gauge === null) return null;
    conn.ironwallCounted = true;
    if (this.gauge.inc(conn.ipKey) > this.s.maxConnectionsPerIp) return { code: 1008, reason: 'too many connections' };
    return null;
  }

  close(conn) {
    if (this.gauge !== null && conn.ironwallCounted) { conn.ironwallCounted = false; this.gauge.dec(conn.ipKey); }
  }

  /** @returns {{code: number, reason: string}|null} */
  message(conn, size) {
    if (size > this.s.maxMessageBytes) return { code: 1009, reason: 'message too large' };
    if (this.rate !== null && !this.rate.hit(conn.ipKey, this.s.messages, Date.now()).allowed) return { code: 1008, reason: 'message rate exceeded' };
    return null;
  }
}

function toBuffer(data) {
  if (typeof data === 'string' || Buffer.isBuffer(data)) return data;
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  if (Array.isArray(data)) return Buffer.concat(data);
  if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  return data;
}

function onSocketError() { /* the connection is closed by the library; nothing else to do */ }

function guardSocket(guard, ws, req, policy) {
  if (ws[PROTECTED]) return;
  ws[PROTECTED] = true;
  const conn = guard.wsOpen(req, (code, reason) => {
    try { ws.close(code, reason); } catch (_) { /* already closing */ }
    // A peer that ignores the close frame is cut off.
    const timer = setTimeout(() => { try { if (typeof ws.terminate === 'function') ws.terminate(); } catch (_) { /* gone */ } }, 1000);
    if (typeof timer.unref === 'function') timer.unref();
  });
  ws.once('close', () => { guard.wsClose(conn); if (policy !== undefined && policy !== null) policy.close(conn); });
  // A protocol error on a socket without an 'error' listener would otherwise end the process.
  ws.on('error', onSocketError);
  const emit = ws.emit;
  const guarded = function ironwallWsEmit(type, data, isBinary) {
    if (type !== 'message') return emit.apply(this, arguments);
    const payload = toBuffer(data);
    if (policy) {
      const own = policy.message(conn, Buffer.isBuffer(payload) ? payload.length : Buffer.byteLength(String(payload)));
      if (own !== null) { conn.close(own.code, own.reason); return false; }
    }
    const refusal = policy && !policy.s.inspect ? null : guard.wsMessage(conn, payload, isBinary === true);
    if (refusal !== null) { conn.close(refusal.code, refusal.reason); return false; }
    if (!guard.raspActive || !conn.last) return emit.apply(this, arguments);
    const self = this;
    const args = arguments;
    try {
      return guard.als.run(conn.last, () => emit.apply(self, args));
    } catch (e) {
      // A message listener ran a guarded synchronous operation and did not catch the refusal:
      // the connection is closed instead of the error ending the process.
      if (e !== null && typeof e === 'object' && e.code === 'IRONWALL_BLOCKED') { conn.close(1008, 'Policy violation'); return true; }
      throw e;
    }
  };
  ws.emit = guarded;
  if (policy !== undefined && policy !== null) {
    const refusal = policy.handshake(req) || policy.open(conn);
    if (refusal !== null) conn.close(refusal.code, refusal.reason);
  }
}

/**
 * @param {object} guard
 * @param {object} wss a WebSocketServer from the `ws` package
 * @param {object} [opts] settings for this server only
 * @returns {object} the same server
 */
function protect(guard, wss, opts) {
  if (!wss || typeof wss.handleUpgrade !== 'function' || typeof wss.emit !== 'function') throw new TypeError('ironwall: ws() needs a WebSocketServer from the "ws" package');
  if (wss[PROTECTED]) return wss;
  wss[PROTECTED] = true;
  const cfg = guard.cfg.websocket;
  const own = settings(cfg, opts);
  const policy = own === null ? null : new Policy(own);
  const maxPayload = own !== null ? own.maxMessageBytes : (cfg === null ? 0 : cfg.maxMessageBytes);
  if (maxPayload > 0 && wss.options && typeof wss.options === 'object') {
    const cur = wss.options.maxPayload;
    if (typeof cur !== 'number' || cur === 0 || cur > maxPayload) wss.options.maxPayload = maxPayload;
  }
  const handleUpgrade = wss.handleUpgrade;
  wss.handleUpgrade = function ironwallHandleUpgrade(req, socket, head, cb) {
    const self = this;
    guard.upgrade(req, socket, () => handleUpgrade.call(self, req, socket, head, function (ws, request) {
      // Guard the socket before anything else can receive its messages.
      try { guardSocket(guard, ws, request || req, policy); } catch (e) { guard._internalError(e, 'ws'); }
      return typeof cb === 'function' ? cb.apply(this, arguments) : undefined;
    }));
  };
  const emit = wss.emit;
  wss.emit = function ironwallWssEmit(type, ws, req) {
    if (type === 'connection' && ws && typeof ws.emit === 'function') {
      try { guardSocket(guard, ws, req, policy); } catch (e) { guard._internalError(e, 'ws'); }
    }
    return emit.apply(this, arguments);
  };
  return wss;
}

module.exports = { protect, guardSocket, settings, Policy };
