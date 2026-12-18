'use strict';

/**
 * Adapter for Socket.IO servers.
 *
 * The Engine.IO transport underneath runs over the HTTP server (long-polling
 * requests and the WebSocket upgrade), so the HTTP server is attached as well
 * when it is reachable. On top of that, every event packet is inspected before
 * the application's listeners see it.
 */

const serverAdapter = require('../server');
const { settings, Policy } = require('./ws');

const PROTECTED = Symbol.for('ironwall.socketio');
const NSP_PROTECTED = Symbol.for('ironwall.socketio.namespace');

/** Size of an event packet, for the per-server payload cap. */
function packetBytes(packet) {
  if (typeof packet === 'string') return Buffer.byteLength(packet);
  if (Buffer.isBuffer(packet)) return packet.length;
  if (packet === null || typeof packet !== 'object') return 0;
  let total = 0;
  const data = Array.isArray(packet) ? packet : [packet];
  for (let i = 0; i < data.length; i++) {
    const v = data[i];
    if (typeof v === 'string') total += Buffer.byteLength(v);
    else if (Buffer.isBuffer(v)) total += v.length;
    else if (ArrayBuffer.isView(v)) total += v.byteLength;
    else if (v !== null && typeof v === 'object') { try { total += Buffer.byteLength(JSON.stringify(v)); } catch (_) { /* cyclic: not measurable */ } }
  }
  return total;
}

/**
 * @param {object} guard
 * @param {object} io a Socket.IO server
 * @param {object} [opts] settings for this server only
 * @returns {object} the same server
 */
function protect(guard, io, opts) {
  if (!io || typeof io.use !== 'function' || typeof io.on !== 'function') throw new TypeError('ironwall: socketio() needs a Socket.IO server');
  if (io[PROTECTED]) return io;
  io[PROTECTED] = true;
  const own = settings(guard.cfg.websocket, opts);
  const policy = own === null ? null : new Policy(own);
  if (io.httpServer && typeof io.httpServer.emit === 'function') {
    try { serverAdapter.attach(guard, io.httpServer); } catch (e) { guard._internalError(e, 'socketio'); }
  }

  const apply = (nsp) => {
    if (!nsp || typeof nsp.use !== 'function' || nsp[NSP_PROTECTED]) return;
    nsp[NSP_PROTECTED] = true;
    nsp.use((socket, next) => {
      let conn;
      try {
        conn = guard.wsOpen(socket.request, () => { try { socket.disconnect(true); } catch (_) { /* gone */ } });
        socket.on('disconnect', () => { guard.wsClose(conn); if (policy !== null) policy.close(conn); });
        const hs = socket.handshake || {};
        let refusal = policy === null ? null : (policy.handshake(socket.request) || policy.open(conn));
        if (refusal === null && (policy === null || policy.s.inspect)) refusal = guard.wsMessage(conn, { auth: hs.auth, query: hs.query });
        if (refusal !== null) {
          guard.wsClose(conn);
          if (policy !== null) policy.close(conn);
          const err = new Error('forbidden');
          err.data = { code: 'IRONWALL_BLOCKED' };
          next(err);
          return;
        }
        socket.use((packet, proceed) => {
          let r = policy === null ? null : policy.message(conn, packetBytes(packet));
          if (r === null && (policy === null || policy.s.inspect)) r = guard.wsMessage(conn, packet);
          if (r !== null) { conn.close(r.code, r.reason); return; } // the packet is dropped and the socket closed
          if (!guard.raspActive || !conn.last) { proceed(); return; }
          try {
            guard.als.run(conn.last, proceed);
          } catch (e) {
            // An event listener did not catch a refusal from a runtime guard: close the socket, keep the process.
            if (e !== null && typeof e === 'object' && e.code === 'IRONWALL_BLOCKED') { conn.close(1008, 'Policy violation'); return; }
            throw e;
          }
        });
      } catch (e) {
        guard._internalError(e, 'socketio');
        if (!guard.cfg.failOpen) { next(new Error('forbidden')); return; }
      }
      next();
    });
  };

  apply(typeof io.of === 'function' ? io.of('/') : io);
  if (io._nsps && typeof io._nsps.forEach === 'function') io._nsps.forEach((nsp) => apply(nsp));
  io.on('new_namespace', apply);
  return io;
}

module.exports = { protect };
