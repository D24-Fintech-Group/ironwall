'use strict';

/**
 * What happens with no proxy settings at all.
 *
 * Most servers sit behind something: nginx on the same machine, a load balancer on a private
 * address, a CDN. If ironwall counted that something as one client, the rate limit of one client
 * would apply to all visitors together and a ban would lock everybody out. The defaults must not
 * do that, and must not let anyone forge an address either.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const ironwall = require('..');
const protocol = require('../lib/protocol');
const { resolveConfig } = require('../lib/config');
const { start } = require('./helpers/app');
const { request } = require('./helpers/http');

const req = (peer, headers) => ({ socket: { remoteAddress: peer }, headers: headers || {}, url: '/', method: 'GET' });
const resolve = (options, r) => protocol.resolveClient(r, resolveConfig(options));
const ATTACK = '/?q=' + encodeURIComponent("1' UNION SELECT password FROM users--");

test('Cloudflare is recognised without configuration, and only Cloudflare', () => {
  // A request from one of Cloudflare's published ranges: its CF-Connecting-IP is the client.
  let c = resolve({}, req('173.245.48.9', { 'cf-connecting-ip': '203.0.113.77' }));
  assert.deepEqual([c.ip.s, c.viaProxy, c.peerTrusted], ['203.0.113.77', true, true]);
  c = resolve({}, req('2606:4700:10::1', { 'cf-connecting-ip': '2001:db8::7' }));
  assert.equal(c.viaProxy, true);

  // Anyone else sending that header is not believed.
  c = resolve({}, req('198.51.100.1', { 'cf-connecting-ip': '203.0.113.77' }));
  assert.deepEqual([c.ip.s, c.viaProxy, c.peerTrusted], ['198.51.100.1', false, false]);

  // X-Forwarded-For is never believed by default, not even from a private address: a proxy that does not
  // set the header itself would pass on whatever the client wrote.
  c = resolve({}, req('10.0.0.5', { 'x-forwarded-for': '203.0.113.9' }));
  assert.deepEqual([c.ip.s, c.viaProxy], ['10.0.0.5', false]);
  c = resolve({}, req('173.245.48.9', { 'x-forwarded-for': '203.0.113.9' }));
  assert.deepEqual([c.ip.s, c.viaProxy, c.infra], ['173.245.48.9', false, true], 'a Cloudflare address without its own header is not a client');

  // trustProxy: false switches the recognition off.
  c = resolve({ trustProxy: false }, req('173.245.48.9', { 'cf-connecting-ip': '203.0.113.77' }));
  assert.deepEqual([c.ip.s, c.viaProxy, c.peerTrusted], ['173.245.48.9', false, false]);
  // Naming the proxies yourself replaces it.
  c = resolve({ trustProxy: ['10.0.0.0/8'] }, req('173.245.48.9', { 'cf-connecting-ip': '203.0.113.77' }));
  assert.deepEqual([c.ip.s, c.viaProxy], ['173.245.48.9', false]);
  assert.throws(() => resolveConfig({ privateAddresses: 'ban' }), /privateAddresses/);
});

test('which addresses are counted as clients', () => {
  const wall = ironwall({ log: false });
  const strict = ironwall({ log: false, privateAddresses: 'limit' });
  const limited = (w, r) => w.guard._context(r, null).limited;
  try {
    assert.equal(limited(wall, req('203.0.113.5')), true, 'a public address');
    assert.equal(limited(wall, req('127.0.0.1')), false, 'loopback: a local proxy or the machine itself');
    assert.equal(limited(wall, req('10.1.2.3')), false, 'a private address: a load balancer or an internal service');
    assert.equal(limited(wall, req('::1')), false);
    assert.equal(limited(wall, req('173.245.48.9', { 'cf-connecting-ip': '203.0.113.77' })), true, 'the visitor behind Cloudflare');
    assert.equal(limited(wall, req('173.245.48.9')), false, 'a Cloudflare address by itself');
    assert.equal(limited(strict, req('127.0.0.1')), true);
    assert.equal(limited(strict, req('10.1.2.3')), true);
  } finally { wall.close(); strict.close(); }
});

test('behind a proxy nobody configured: no shared rate limit, no shared lock-out, one clear warning', async () => {
  // The test client is on loopback and sends a forwarding header, exactly like nginx on the same machine would.
  const proxied = { 'x-forwarded-for': '203.0.113.50' };
  const handler = (rq, rs) => {
    rq.resume();
    rq.on('end', () => { rs.statusCode = rq.url.startsWith('/login') ? 401 : 200; rs.end('x'); });
  };
  const app = await start({ rateLimit: { window: '1m', max: 20 }, authLimit: { max: 3, attempts: 10, accountMax: 5 } }, handler);
  try {
    for (let i = 0; i < 45; i++) assert.equal((await request(app.port, { path: '/page', headers: proxied })).status, 200, 'request ' + i);
    // Twelve failed sign-ins for twelve different users: no address is locked out, because the address is everybody's.
    for (let i = 0; i < 12; i++) {
      // A different password each time: the same one on twelve accounts is spraying, which is
      // stopped on purpose and tested with the sign-in protections.
      const r = await request(app.port, { path: '/login', body: { username: 'user' + i, password: 'wrong' + i }, headers: proxied });
      assert.equal(r.status, 401, 'attempt ' + i);
    }
    // Guessing one account is still stopped: that limit does not depend on addresses.
    const statuses = [];
    for (let i = 0; i < 8; i++) statuses.push((await request(app.port, { path: '/login', body: { username: 'victim', password: 'guess-' + i }, headers: proxied })).status);
    assert.deepEqual(statuses, [401, 401, 401, 401, 401, 429, 429, 429]);
    // Attacks are refused as always, but the shared address is never banned.
    for (let i = 0; i < 4; i++) assert.equal((await request(app.port, { path: ATTACK, headers: proxied })).status, 403);
    assert.equal((await request(app.port, { path: '/page', headers: proxied })).status, 200);
    assert.equal(app.wall.bans().length, 0);

    const warnings = app.events.filter((e) => e.action === 'warning');
    assert.equal(warnings.length, 1, JSON.stringify(warnings));
    assert.match(warnings[0].message, /trustProxy/);
  } finally { await app.stop(); }
});

test('the same proxy, configured: every visitor is limited and banned alone', async () => {
  const app = await start({ trustProxy: 'loopback', rateLimit: { window: '1m', max: 20 } });
  try {
    const a = { 'x-forwarded-for': '203.0.113.50' };
    const b = { 'x-forwarded-for': '203.0.113.51' };
    for (let i = 0; i < 20; i++) assert.equal((await request(app.port, { path: '/page', headers: a })).status, 200);
    assert.equal((await request(app.port, { path: '/page', headers: a })).status, 429, 'the busy visitor is limited');
    assert.equal((await request(app.port, { path: '/page', headers: b })).status, 200, 'the other one is not');
    await request(app.port, { path: ATTACK, headers: b });
    await request(app.port, { path: ATTACK, headers: b });
    assert.equal(app.wall.isBanned('203.0.113.51'), true);
    assert.equal(app.events.filter((e) => e.action === 'warning').length, 0);
  } finally { await app.stop(); }
});

test('private addresses are limited when asked for', async () => {
  const app = await start({ privateAddresses: 'limit', rateLimit: { window: '1m', max: 5 } });
  try {
    for (let i = 0; i < 5; i++) assert.equal((await request(app.port, { path: '/page' })).status, 200);
    assert.equal((await request(app.port, { path: '/page' })).status, 429);
  } finally { await app.stop(); }
});

/** Open `n` connections at once, send one request on each, report how each ended. */
function openMany(port, n) {
  return Promise.all(Array.from({ length: n }, () => new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1');
    let got = '';
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve({ outcome: v, socket: s }); } };
    s.on('connect', () => s.write('GET /page HTTP/1.1\r\nHost: localhost\r\nUser-Agent: test\r\n\r\n'));
    s.on('data', (d) => { got += d; if (got.includes('\r\n\r\n')) finish(got.slice(9, 12)); });
    s.on('error', () => finish('reset'));
    s.on('close', () => finish('closed'));
  })));
}

test('the connection cap does not apply to a private peer unless asked for', async () => {
  let app = await start({ server: { maxConnectionsPerIp: 3 }, rateLimit: false });
  try {
    const all = await openMany(app.port, 8);
    assert.deepEqual(all.map((c) => c.outcome), Array(8).fill('200'), 'a local proxy may hold many connections');
    for (const c of all) c.socket.destroy();
  } finally { await app.stop(); }
  app = await start({ server: { maxConnectionsPerIp: 3 }, rateLimit: false, privateAddresses: 'limit' });
  try {
    const all = await openMany(app.port, 8);
    assert.equal(all.filter((c) => c.outcome === '200').length, 3);
    for (const c of all) c.socket.destroy();
  } finally { await app.stop(); }
});
