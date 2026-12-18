'use strict';

/**
 * Server-level integration. Attaching to the Node server object protects every
 * request no matter which framework sits on top of it, and reaches the things a
 * middleware never sees: connections, protocol upgrades and HTTP/2 sessions.
 */

const { parseIp, rateKey, isInternal, CLOUDFLARE_SET } = require('./ip');

const ATTACHED = Symbol.for('ironwall.attached');

/** Wrap a plain `(req, res)` listener. */
function wrap(guard, listener) {
  if (typeof listener !== 'function') throw new TypeError('ironwall: wrap() needs a request listener function');
  return function ironwallListener(req, res) {
    return guard.handle(req, res, () => listener.call(this, req, res));
  };
}

/**
 * Protect a server created by http, https or http2. Works for any framework that runs on such
 * a server; call it once, before or after the framework registered its handlers.
 * @param {object} guard
 * @param {object} server http.Server | https.Server | http2 server
 * @returns {object} the server
 */
function attach(guard, server) {
  if (!server || typeof server.emit !== 'function' || typeof server.on !== 'function') throw new TypeError('ironwall: attach() needs an http, https or http2 server');
  if (server[ATTACHED]) return server;
  server[ATTACHED] = guard;
  const emit = server.emit;
  server.emit = function ironwallEmit(type, a, b) {
    if (type === 'request') {
      const args = arguments;
      guard.handle(a, b, () => emit.apply(server, args));
      return true;
    }
    if (type === 'checkContinue') {
      // The client waits for "100 Continue" before sending the body, so the body cannot be held back first.
      const args = arguments;
      guard.handle(a, b, () => emit.apply(server, args), { noHold: true });
      return true;
    }
    if (type === 'upgrade') {
      const args = arguments;
      guard.upgrade(a, b, () => emit.apply(server, args));
      return true;
    }
    return emit.apply(this, arguments);
  };
  harden(guard, server);
  // The application is assembled by the time its server listens: the moment for the startup checks.
  const startup = () => { try { guard.startup(); } catch (e) { guard._internalError(e, 'startup'); } };
  if (server.listening === true) setImmediate(startup); else server.once('listening', startup);
  return server;
}

/** Timeouts, per-address connection cap, early drop of banned sources, HTTP/2 reset budget. */
function harden(guard, server) {
  const cfg = guard.cfg.server;
  if (cfg === null) return;
  const tighten = (prop, value) => {
    if (value === null || value === undefined || !(prop in server)) return;
    const cur = server[prop];
    if (typeof cur !== 'number' || cur === 0 || cur > value) server[prop] = value;
  };
  tighten('headersTimeout', cfg.headersTimeoutMs);
  tighten('requestTimeout', cfg.requestTimeoutMs);
  if (cfg.keepAliveTimeoutMs !== null && 'keepAliveTimeout' in server) server.keepAliveTimeout = cfg.keepAliveTimeoutMs;
  if (cfg.maxRequestsPerSocket !== null && 'maxRequestsPerSocket' in server) server.maxRequestsPerSocket = cfg.maxRequestsPerSocket;

  const trust = guard.cfg.trustProxy;
  server.on('connection', (socket) => {
    const peer = parseIp(socket.remoteAddress || '');
    if (peer === null) return;
    // Connections from our own proxies carry many clients each; limits and bans do not apply to them.
    if (trust.any || (trust.set !== null && trust.set.hasParsed(peer))) return;
    if (trust.auto && CLOUDFLARE_SET.hasParsed(peer)) return;
    const key = rateKey(peer);
    // A private or loopback peer is normally a proxy that opens many connections; it is not capped unless asked for.
    const capped = guard.cfg.limitPrivate || !isInternal(peer);
    if (guard.cfg.mode === 'block') {
      if (guard.reputation !== null && guard.reputation.bannedUntil(key, Date.now()) !== 0) {
        guard.counters.bannedHits++;
        socket.destroy();
        return;
      }
      if (capped && cfg.maxConnectionsPerIp > 0 && guard.connections.get(key) >= cfg.maxConnectionsPerIp) {
        guard.counters.rateLimited++;
        guard._warnOnce('connections', 'a client reached the connection limit (' + cfg.maxConnectionsPerIp + ' per address); further connections from it are dropped');
        socket.destroy();
        return;
      }
    }
    if (!capped) return;
    guard.connections.inc(key);
    socket.once('close', () => guard.connections.dec(key));
  });

  // HTTP/2: a client that makes the server reset stream after stream is abusing the protocol
  // (rapid-reset and its variants). Each session gets a budget of abnormal stream closes.
  if (cfg.http2ResetBudget > 0) {
    const budgets = new WeakMap();
    server.on('stream', (stream) => {
      const session = stream.session; // no longer reachable from the stream once it is closed
      stream.once('close', () => {
        const code = stream.rstCode;
        if (code === 0 || code === undefined) return;
        if (!session || session.destroyed) return;
        const now = Date.now();
        let b = budgets.get(session);
        if (b === undefined || now - b.start > cfg.http2ResetWindowMs) { b = { start: now, count: 0 }; budgets.set(session, b); }
        if (++b.count > cfg.http2ResetBudget) {
          const addr = session.socket && session.socket.remoteAddress;
          const peer = parseIp(addr || '');
          guard._log({ action: 'block', reason: 'http2.reset-flood', ip: peer ? peer.s : '', detail: b.count + ' abnormal stream closes in ' + cfg.http2ResetWindowMs + ' ms', time: new Date().toISOString() });
          guard.counters.blocked++;
          // A proxy, whether named in trustProxy, recognised as Cloudflare or sitting on a private address, is never struck.
          const proxy = peer === null || trust.any || (trust.set !== null && trust.set.hasParsed(peer)) ||
            (trust.auto && CLOUDFLARE_SET.hasParsed(peer)) || (!guard.cfg.limitPrivate && isInternal(peer));
          if (!proxy && guard.cfg.mode === 'block') {
            try { guard.strike(peer.s, 10, 'http2.reset-flood'); } catch (_) { /* banning disabled */ }
          }
          if (guard.cfg.mode === 'block') session.destroy();
        }
      });
    });
  }
}

module.exports = { attach, wrap, harden, ATTACHED };
