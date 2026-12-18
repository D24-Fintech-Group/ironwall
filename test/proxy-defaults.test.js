'use strict';

/**
 * What happens with no proxy settings at all.
 *
 * Most servers sit behind something: nginx on the same machine, a load balancer on a private
 * address, a CDN. If ironwall counted that something as one client, the rate limit of one client
 * would apply to all visitors together and a ban would lock everybody out. So a peer on our own
 * network is read as what it is - a proxy - and the address it forwards is the visitor's. The
 * defaults must not believe anyone else's forwarding header, and must not let a client move its
 * own address by writing one.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const ironwall = require('..');
const protocol = require('../lib/protocol');
const { resolveConfig } = require('../lib/config');
const { start } = require('./helpers/app');
const { request } = require('./helpers/http');

const { parseIp } = require('../lib/ip');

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

  c = resolve({}, req('173.245.48.9', { 'x-forwarded-for': '203.0.113.9' }));
  assert.deepEqual([c.ip.s, c.viaProxy, c.infra], ['173.245.48.9', false, true], 'a Cloudflare address without its own header is not a client');

  // trustProxy: false switches the recognition off.
  c = resolve({ trustProxy: false }, req('173.245.48.9', { 'cf-connecting-ip': '203.0.113.77' }));
  assert.deepEqual([c.ip.s, c.viaProxy, c.peerTrusted], ['173.245.48.9', false, false]);
  c = resolve({ trustProxy: false }, req('127.0.0.1', { 'x-forwarded-for': '203.0.113.9' }));
  assert.deepEqual([c.ip.s, c.viaProxy], ['127.0.0.1', false], 'and off for the local proxy too');
  // Naming the proxies yourself replaces it.
  c = resolve({ trustProxy: ['10.0.0.0/8'] }, req('173.245.48.9', { 'cf-connecting-ip': '203.0.113.77' }));
  assert.deepEqual([c.ip.s, c.viaProxy], ['173.245.48.9', false]);
  assert.throws(() => resolveConfig({ privateAddresses: 'ban' }), /privateAddresses/);
});

test('the proxy in front of this server is read without being configured', () => {
  // A peer on our own network is a reverse proxy: nginx on the same machine, a container
  // network, an internal load balancer. A visitor cannot connect from there, so the address
  // that peer forwards is the visitor's, and every per-address defence works on it.
  let c = resolve({}, req('127.0.0.1', { 'x-forwarded-for': '203.0.113.9' }));
  assert.deepEqual([c.ip.s, c.viaProxy, c.hops], ['203.0.113.9', true, 1]);
  c = resolve({}, req('172.17.0.1', { 'x-real-ip': '203.0.113.9' }));
  assert.deepEqual([c.ip.s, c.viaProxy], ['203.0.113.9', true], 'the other nginx recipe writes one address');

  // A client that writes its own X-Forwarded-For only adds entries to the left of the one the
  // proxy appends, and only the last entry is believed, so forging the header moves nobody:
  // neither the forger nor the address named.
  c = resolve({}, req('127.0.0.1', { 'x-forwarded-for': '9.9.9.9, 203.0.113.9' }));
  assert.equal(c.ip.s, '203.0.113.9', 'the entry the proxy appended decides');
  c = resolve({}, req('127.0.0.1', { 'x-forwarded-for': 'not-an-address, 203.0.113.9' }));
  assert.equal(c.ip.s, '203.0.113.9');

  // Nothing is stepped over on the way, whatever the appended address looks like. A walk that
  // skipped "addresses that look like one of ours" would hand the decision to every client whose
  // own address is one of those: carrier-grade NAT, a private network, or a call from inside
  // Cloudflare. Each of these is the forger's real address, appended by the proxy, and each wins.
  for (const own of ['100.80.1.2', '10.1.2.3', '172.70.1.5', 'fd00::9']) {
    c = resolve({}, req('127.0.0.1', { 'x-forwarded-for': '203.0.113.7, ' + own } ));
    assert.equal(c.ip.s, parseIp(own).s, 'a visitor on ' + own + ' cannot name another address');
  }

  // A chain through a CDN nobody named: the address nearest to us is the one counted, and `hops`
  // says it was not the only candidate, which is what the startup warning is built on.
  c = resolve({}, req('10.0.0.5', { 'x-forwarded-for': '203.0.113.9, 198.51.100.4' }));
  assert.deepEqual([c.ip.s, c.hops], ['198.51.100.4', 2]);
  // Cloudflare's edge is such a CDN: its address is never one visitor, so it is infrastructure
  // rather than a client to limit and ban. trustProxy: 'cloudflare' reads its header instead.
  c = resolve({}, req('10.0.0.5', { 'x-forwarded-for': '203.0.113.9, 173.245.48.9' }));
  assert.deepEqual([c.ip.s, c.infra], ['173.245.48.9', true], 'Cloudflare in front of a local proxy');

  // Nothing to read: the peer stays the client, as before.
  c = resolve({}, req('127.0.0.1', {}));
  assert.deepEqual([c.ip.s, c.viaProxy], ['127.0.0.1', false]);
  c = resolve({}, req('127.0.0.1', { 'x-forwarded-for': 'garbage' }));
  assert.deepEqual([c.ip.s, c.viaProxy], ['127.0.0.1', false]);

  // The address the application builds its links from is not covered by this: an unnamed proxy
  // passes a client's X-Forwarded-Host straight through, so it is still stripped.
  assert.equal(resolve({}, req('127.0.0.1', { 'x-forwarded-for': '203.0.113.9' })).hostTrusted, false);
  assert.equal(resolve({ trustProxy: 'loopback' }, req('127.0.0.1', {})).hostTrusted, true);
});

test('a forwarding header too long to read whole is read from the end', () => {
  // Padding the header used to switch client identification off: over 2 KB it was dropped, the
  // peer became the client, and a private peer is exempt from every per-address defence. The
  // entry that decides is the one the proxy appended, which is at the end, so that is what is
  // read - the padding only pushes the client's own forgeries out of sight.
  const padded = ('203.0.113.9, ').repeat(300) + '198.51.100.2';
  assert.ok(padded.length > 3000, 'the header is longer than the bound');
  let c = resolve({}, req('127.0.0.1', { 'x-forwarded-for': padded }));
  assert.deepEqual([c.ip.s, c.viaProxy], ['198.51.100.2', true]);
  c = resolve({ trustProxy: 'loopback' }, req('127.0.0.1', { 'x-forwarded-for': padded }));
  assert.deepEqual([c.ip.s, c.viaProxy], ['198.51.100.2', true], 'the same for a proxy that was named');
  // A part-entry at the left-hand edge of the window ends the walk and decides nothing.
  c = resolve({}, req('127.0.0.1', { 'x-forwarded-for': 'x'.repeat(4000) + ', 198.51.100.3' }));
  assert.equal(c.ip.s, '198.51.100.3');

  const wall = ironwall({ log: false });
  try {
    const ctx = wall.guard._context(req('127.0.0.1', { 'x-forwarded-for': padded }), null);
    assert.equal(ctx.limited, true, 'and the visitor is still rate-limited and bannable');
  } finally { wall.close(); }
});

test('a forged entry never borrows an allowlisted address', async () => {
  // The allowlist bypasses every check, so the address it is matched against has to be one the
  // client cannot choose. A visitor whose own address is carrier-grade NAT (a mobile network)
  // sends the allowlisted address in front of it and the proxy appends theirs after it.
  const app = await start({ allowlist: ['203.0.113.7'], rateLimit: false });
  try {
    assert.equal((await request(app.port, { path: ATTACK, headers: { 'x-forwarded-for': '100.80.1.2' } })).status, 403, 'the attack from that visitor is refused');
    assert.equal((await request(app.port, { path: ATTACK, headers: { 'x-forwarded-for': '203.0.113.7, 100.80.1.2' } })).status, 403, 'and naming the allowlisted address changes nothing');
    assert.equal((await request(app.port, { path: ATTACK, headers: { 'x-forwarded-for': '203.0.113.7, 172.70.1.5' } })).status, 403, 'the same from inside Cloudflare');
    assert.equal((await request(app.port, { path: ATTACK, headers: { 'x-forwarded-for': '203.0.113.7' } })).status, 200, 'the allowlisted visitor itself is still let through');
  } finally { await app.stop(); }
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
    assert.equal(limited(wall, req('127.0.0.1', { 'x-forwarded-for': '203.0.113.50' })), true, 'the visitor behind a local proxy');
    assert.equal(limited(wall, req('10.1.2.3', { 'x-forwarded-for': '10.1.2.9' })), false, 'an internal client stays exempt');
    assert.equal(limited(strict, req('127.0.0.1')), true);
    assert.equal(limited(strict, req('10.1.2.3')), true);
  } finally { wall.close(); strict.close(); }
});

test('behind a proxy nobody configured: every visitor is limited and banned alone', async () => {
  // The test client is on loopback and sends a forwarding header, exactly like nginx on the same machine would.
  const proxied = { 'x-forwarded-for': '203.0.113.50' };
  const other = { 'x-forwarded-for': '203.0.113.51' };
  const app = await start({ rateLimit: { window: '1m', max: 20 } });
  try {
    for (let i = 0; i < 20; i++) assert.equal((await request(app.port, { path: '/page', headers: proxied })).status, 200, 'request ' + i);
    assert.equal((await request(app.port, { path: '/page', headers: proxied })).status, 429, 'the busy visitor is limited');
    assert.equal((await request(app.port, { path: '/page', headers: other })).status, 200, 'everybody else is untouched');

    // Two attacks from one visitor: that visitor is banned, and nobody else is.
    for (let i = 0; i < 2; i++) assert.equal((await request(app.port, { path: ATTACK, headers: other })).status, 403);
    assert.equal(app.wall.isBanned('203.0.113.51'), true);
    assert.equal(app.wall.isBanned('203.0.113.52'), false);
    assert.equal((await request(app.port, { path: '/page', headers: { 'x-forwarded-for': '203.0.113.52' } })).status, 200);

    // The ban cannot be dodged, and nobody else can be put in it, by writing the header: the
    // proxy appends the real address after whatever the client wrote.
    assert.equal((await request(app.port, { path: '/page', headers: { 'x-forwarded-for': '203.0.113.60, 203.0.113.51' } })).status, 403, 'the forger is still the banned visitor');
    assert.equal(app.wall.isBanned('203.0.113.60'), false, 'and the address they named is not banned');

    // The operator is told once how the addresses are being read.
    const warnings = app.events.filter((e) => e.action === 'warning');
    assert.equal(warnings.length, 1, JSON.stringify(warnings));
    assert.match(warnings[0].message, /trustProxy/);
  } finally { await app.stop(); }
});

test('a sign-in flood behind that proxy is stopped per visitor, not for everybody', async () => {
  const handler = (rq, rs) => {
    rq.resume();
    rq.on('end', () => { rs.statusCode = rq.url.startsWith('/login') ? 401 : 200; rs.end('x'); });
  };
  const app = await start({ authLimit: { max: 3, attempts: 10, accountMax: 5 }, ban: false }, handler);
  try {
    const guesses = [];
    for (let i = 0; i < 6; i++) {
      const r = await request(app.port, { path: '/login', body: { username: 'victim', password: 'guess-' + i }, headers: { 'x-forwarded-for': '203.0.113.70' } });
      guesses.push(r.status);
    }
    assert.deepEqual(guesses, [401, 401, 401, 429, 429, 429], 'the guessing visitor is stopped after three failures');
    const innocent = await request(app.port, { path: '/login', body: { username: 'victim', password: 'right' }, headers: { 'x-forwarded-for': '203.0.113.71' } });
    assert.equal(innocent.status, 401, 'everybody else can still sign in');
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
  // These connections carry no forwarding header, so the peer is all there is to go on.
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
