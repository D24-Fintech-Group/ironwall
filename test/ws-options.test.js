'use strict';

// Per-server WebSocket settings: wall.ws(wss, opts) and wall.socketio(io, opts).

const test = require('node:test');
const assert = require('node:assert/strict');
const { settings, Policy } = require('../lib/adapters/ws');

const BASE = { originSet: null, originHosts: null, requireOrigin: false, maxMessageBytes: 1048576, messages: 120, windowMs: 10000, maxConnectionsPerIp: 30, inspect: true };

test('a server without options of its own keeps the guard settings', () => {
  assert.equal(settings(BASE, undefined), null);
  assert.equal(settings(BASE, null), null);
  assert.equal(settings(BASE, {}), null);
  assert.equal(settings(BASE, { somethingElse: 1 }), null);
});

test('options override the guard settings field by field', () => {
  const s = settings(BASE, { maxMessageBytes: '4kb', window: '1s' });
  assert.equal(s.maxMessageBytes, 4096);
  assert.equal(s.windowMs, 1000);
  assert.equal(s.messages, 120, 'what was not given is inherited');
  assert.equal(s.maxConnectionsPerIp, 30);
  assert.equal(s.inspect, true);
  // Without a websocket section the options stand on their own.
  const alone = settings(null, { maxMessageBytes: 100 });
  assert.equal(alone.maxMessageBytes, 100);
  assert.equal(alone.messages, 0);
});

test('the per-server payload cap, message rate and connection cap are enforced', () => {
  const p = new Policy(settings(BASE, { maxMessageBytes: 64, messages: 2, window: '10s', maxConnectionsPerIp: 1 }));
  const first = { ipKey: 'ip-a' };
  const second = { ipKey: 'ip-a' };
  assert.equal(p.open(first), null);
  assert.deepEqual(p.open(second), { code: 1008, reason: 'too many connections' });
  p.close(second);
  assert.deepEqual(p.message(first, 65), { code: 1009, reason: 'message too large' });
  assert.equal(p.message(first, 64), null);
  assert.equal(p.message(first, 1), null);
  assert.deepEqual(p.message(first, 1), { code: 1008, reason: 'message rate exceeded' });
  assert.equal(p.message({ ipKey: 'ip-b' }, 1), null, 'the rate is per address');
  p.close(first);
  assert.equal(p.open({ ipKey: 'ip-a' }), null, 'a closed connection frees its slot');
});

test('a server can require an origin and name the ones it accepts', () => {
  const p = new Policy(settings(BASE, { origins: ['https://app.example', '*.ok.example'], requireOrigin: true }));
  const hs = (headers) => p.handshake({ headers });
  assert.equal(hs({ host: 'app.example', origin: 'https://app.example' }), null);
  assert.equal(hs({ host: 'app.example', origin: 'https://x.ok.example' }), null);
  assert.equal(hs({ host: 'app.example', origin: 'https://app.example:443' }), null);
  assert.deepEqual(hs({ host: 'app.example', origin: 'https://evil.example' }), { code: 1008, reason: 'cross-site origin' });
  assert.deepEqual(hs({ host: 'app.example', origin: 'null' }), { code: 1008, reason: 'cross-site origin' });
  assert.deepEqual(hs({ host: 'app.example' }), { code: 1008, reason: 'origin required' });
  // Same host as the server is always its own origin.
  const open = new Policy(settings(BASE, { origins: [] }));
  assert.equal(open.handshake({ headers: { host: 'app.example', origin: 'https://app.example' } }), null);
  assert.equal(open.handshake({ headers: { host: 'app.example' } }), null, 'a non-browser client sends none');
});
