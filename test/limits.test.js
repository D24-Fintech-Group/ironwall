'use strict';

// Rate limits, brute-force protection, strikes and bans, client-address resolution.

const test = require('node:test');
const assert = require('node:assert/strict');
const { start } = require('./helpers/app');
const { request } = require('./helpers/http');
const { Reputation } = require('../lib/reputation');
const { WindowCounter } = require('../lib/ratelimit');
const { parseIp, rateKey, classify, CidrSet } = require('../lib/ip');
const protocol = require('../lib/protocol');
const { resolveConfig } = require('../lib/config');

// Requests come from the test process on loopback; a trusted "proxy" header gives each test client its own public address.
const PROXY = { trustProxy: 'loopback' };
const from = (ip, extra) => Object.assign({ 'x-forwarded-for': ip }, extra);
const ATTACK = '/?q=' + encodeURIComponent("1' UNION SELECT password FROM users--");

test('sliding-window counter', () => {
  const c = new WindowCounter(1000, 100);
  let now = 10_000;
  for (let i = 0; i < 5; i++) assert.equal(c.hit('a', 5, now).allowed, true);
  const denied = c.hit('a', 5, now);
  assert.equal(denied.allowed, false);
  assert.ok(denied.resetMs > 0 && denied.resetMs <= 1000);
  assert.equal(c.hit('b', 5, now).allowed, true, 'keys are independent');
  now += 1500; // halfway through the next window, half of the previous window still counts
  assert.equal(c.hit('a', 5, now).allowed, true);
  assert.ok(c.peek('a', now) > 3 && c.peek('a', now) < 4);
  now += 2500;
  assert.equal(c.peek('a', now), 0);
  // the table is bounded
  for (let i = 0; i < 1000; i++) c.hit('k' + i, 5, now);
  assert.ok(c.size <= 100);
});

test('reputation: strikes decay, bans escalate and expire', () => {
  const r = new Reputation({ strikeLimit: 10, halfLifeMs: 60_000, banDurationsMs: [1000, 5000, 20_000], maxKeys: 50 });
  let now = 1_000_000;
  assert.equal(r.strike('a', 5, 'x', now).banned, false);
  assert.equal(r.strike('a', 5, 'x', now + 5).banned, true, 'two full-weight offences reach the limit');
  assert.equal(r.bannedUntil('a', now + 10), now + 5 + 1000);
  assert.equal(r.bannedUntil('a', now + 2000), 0, 'ban expired');
  now += 10_000;
  r.strike('a', 10, 'x', now);
  assert.equal(r.bannedUntil('a', now + 1) - now, 5000, 'second ban is longer');
  now += 10_000;
  r.strike('a', 10, 'x', now);
  assert.equal(r.bannedUntil('a', now + 1) - now, 20_000);
  now += 30_000;
  r.strike('a', 10, 'x', now);
  assert.equal(r.bannedUntil('a', now + 1) - now, 20_000, 'the last duration repeats');
  // decay: 6 points, one half-life later 3 remain, 6 more do not reach 10
  now += 100_000;
  r.strike('b', 6, 'x', now);
  assert.equal(r.strike('b', 6, 'x', now + 60_000).banned, false);
  assert.equal(r.strike('b', 2, 'x', now + 60_001).banned, true);
  assert.equal(r.unban('b'), true);
  assert.equal(r.bannedUntil('b', now + 60_002), 0);
  for (let i = 0; i < 500; i++) r.strike('k' + i, 1, 'x', now);
  assert.ok(r.size <= 50, 'bounded');
});

test('addresses: parsing, classification, IPv6 /64 keys, CIDR sets', () => {
  assert.equal(parseIp('::ffff:192.0.2.9').s, '192.0.2.9');
  assert.equal(parseIp('[2001:db8::1]:443').s, '2001:db8:0:0:0:0:0:1');
  assert.equal(parseIp('192.0.2.9:8080').s, '192.0.2.9');
  assert.equal(parseIp('fe80::1%eth0').v, 6);
  for (const bad of ['', 'abc', '1.2.3', '1.2.3.4.5', '256.1.1.1', '01.2.3.4', '1.2.3.4 ', ':::', '1::2::3', 'g::1']) {
    if (bad === '1.2.3.4 ') { assert.equal(parseIp(bad).s, '1.2.3.4'); continue; }
    assert.equal(parseIp(bad), null, JSON.stringify(bad));
  }
  assert.equal(rateKey(parseIp('2001:db8:1:2:aaaa::1')), rateKey(parseIp('2001:db8:1:2:bbbb::2')), 'same /64');
  assert.notEqual(rateKey(parseIp('2001:db8:1:2::1')), rateKey(parseIp('2001:db8:1:3::1')));
  const cls = (s) => classify(parseIp(s));
  assert.equal(cls('8.8.8.8'), 'public');
  assert.equal(cls('10.1.2.3'), 'private');
  assert.equal(cls('172.31.0.1'), 'private');
  assert.equal(cls('192.168.1.1'), 'private');
  assert.equal(cls('127.0.0.1'), 'loopback');
  assert.equal(cls('::1'), 'loopback');
  assert.equal(cls('169.254.169.254'), 'metadata');
  assert.equal(cls('169.254.1.1'), 'linklocal');
  assert.equal(cls('100.64.0.1'), 'cgnat');
  assert.equal(cls('fd00:ec2::254'), 'metadata');
  assert.equal(cls('fc00::1'), 'private');
  assert.equal(cls('fe80::1'), 'linklocal');
  assert.equal(cls('64:ff9b::7f00:1'), 'loopback', 'NAT64 form of 127.0.0.1');
  assert.equal(cls('2002:7f00:1::'), 'loopback', '6to4 form of 127.0.0.1');
  assert.equal(cls('::7f00:1'), 'loopback', 'IPv4-compatible form');
  assert.equal(cls('0.0.0.0'), 'unspecified');
  assert.equal(cls('2606:4700::1'), 'public');
  const set = new CidrSet(['10.0.0.0/8', '192.0.2.7', '2001:db8::/32']);
  assert.equal(set.has('10.200.1.1'), true);
  assert.equal(set.has('11.0.0.1'), false);
  assert.equal(set.has('192.0.2.7'), true);
  assert.equal(set.has('192.0.2.8'), false);
  assert.equal(set.has('2001:db8:ffff::1'), true);
  assert.equal(set.has('2001:db9::1'), false);
  assert.throws(() => new CidrSet(['10.0.0.0/33']), /prefix length/);
  assert.throws(() => new CidrSet(['nonsense']), /invalid IP/);
});

test('client address: forwarding headers are believed only from configured proxies', () => {
  const req = (peer, headers) => ({ socket: { remoteAddress: peer }, headers });
  const ipOf = (cfg, r) => { const c = protocol.resolveClient(r, resolveConfig(cfg)); return [c.ip && c.ip.s, c.viaProxy]; };
  // no proxy configured: headers are ignored
  assert.deepEqual(ipOf({}, req('198.51.100.1', { 'x-forwarded-for': '1.2.3.4' })), ['198.51.100.1', false]);
  // Cloudflare: its header, only from its ranges
  assert.deepEqual(ipOf({ trustProxy: 'cloudflare' }, req('173.245.48.9', { 'cf-connecting-ip': '203.0.113.77' })), ['203.0.113.77', true]);
  assert.deepEqual(ipOf({ trustProxy: 'cloudflare' }, req('2606:4700:10::1', { 'cf-connecting-ip': '2001:db8::7' })), ['2001:db8:0:0:0:0:0:7', true]);
  assert.deepEqual(ipOf({ trustProxy: 'cloudflare' }, req('198.51.100.1', { 'cf-connecting-ip': '203.0.113.77' })), ['198.51.100.1', false], 'an attacker connecting directly cannot pose as someone else');
  // X-Forwarded-For: the right-most address that is not one of our proxies
  const cfg = { trustProxy: ['10.0.0.0/8'] };
  assert.deepEqual(ipOf(cfg, req('10.0.0.5', { 'x-forwarded-for': '6.6.6.6, 203.0.113.9' })), ['203.0.113.9', true], 'a client-supplied first hop is not believed');
  assert.deepEqual(ipOf(cfg, req('10.0.0.5', { 'x-forwarded-for': '203.0.113.9, 10.0.0.7' })), ['203.0.113.9', true], 'our own second proxy is skipped');
  assert.deepEqual(ipOf(cfg, req('10.0.0.5', { 'x-forwarded-for': 'garbage' })), ['10.0.0.5', false]);
  assert.deepEqual(ipOf(cfg, req('10.0.0.5', {})), ['10.0.0.5', false]);
  assert.deepEqual(ipOf({ trustProxy: true, clientIpHeader: 'x-real-ip' }, req('198.51.100.1', { 'x-real-ip': '203.0.113.5' })), ['203.0.113.5', true]);
  assert.deepEqual(ipOf({ trustProxy: ['10.0.0.0/8'], clientIpHeader: 'forwarded' }, req('10.0.0.5', { forwarded: 'for=6.6.6.6, for="[2001:db8::9]:1234";proto=https' })), ['2001:db8:0:0:0:0:0:9', true]);
});

test('origin lock: only the proxy may talk to the server', () => {
  const cfg = resolveConfig({ trustProxy: 'cloudflare', requireProxy: true });
  const check = (peer) => { const r = { socket: { remoteAddress: peer }, headers: {} }; return protocol.checkOriginLock(r, { client: protocol.resolveClient(r, cfg) }, cfg); };
  assert.equal(check('173.245.48.9'), null);
  assert.equal(check('127.0.0.1'), null, 'health checks from the machine itself keep working');
  assert.equal(check('198.51.100.1').id, 'origin.not-via-proxy', 'a direct connection to the origin address is refused');
  assert.throws(() => resolveConfig({ requireProxy: true }), /trustProxy/);
});

test('origin secret header', async () => {
  const app = await start({ originSecret: { header: 'X-Origin-Auth', value: 'a-long-random-secret-0123456789' }, rateLimit: false });
  try {
    assert.equal((await request(app.port, { path: '/' })).status, 403);
    assert.equal((await request(app.port, { path: '/', headers: { 'x-origin-auth': 'wrong' } })).status, 403);
    const ok = await request(app.port, { path: '/', headers: { 'x-origin-auth': 'a-long-random-secret-0123456789' } });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.headers['x-origin-auth'], undefined, 'the secret is not passed on to the application');
    assert.throws(() => resolveConfig({ originSecret: { header: 'x', value: 'short' } }), /16 characters/);
  } finally { await app.stop(); }
});

test('rate limit per client', async () => {
  const app = await start(Object.assign({ rateLimit: { window: '1m', max: 5 }, allowlist: ['198.51.100.200'] }, PROXY));
  try {
    for (let i = 0; i < 5; i++) assert.equal((await request(app.port, { path: '/', headers: from('198.51.100.1') })).status, 200);
    const r = await request(app.port, { path: '/', headers: from('198.51.100.1') });
    assert.equal(r.status, 429);
    assert.ok(Number(r.headers['retry-after']) >= 1);
    assert.equal((await request(app.port, { path: '/', headers: from('198.51.100.2') })).status, 200, 'another client is unaffected');
    for (let i = 0; i < 12; i++) assert.equal((await request(app.port, { path: '/', headers: from('198.51.100.200') })).status, 200, 'allowlisted');
    assert.ok(app.wall.stats().rateLimited >= 1);
  } finally { await app.stop(); }
});

test('rate limit per route', async () => {
  const app = await start(Object.assign({ rateLimit: { window: '1m', max: 1000 }, routes: [{ path: '/api/export', rateLimit: { window: '1m', max: 2 } }, { path: '/static', rateLimit: false }] }, PROXY));
  try {
    const hit = (p) => request(app.port, { path: p, headers: from('198.51.100.3') }).then((r) => r.status);
    assert.deepEqual([await hit('/api/export'), await hit('/api/export'), await hit('/api/export')], [200, 200, 429]);
    assert.equal(await hit('/api/other'), 200);
    assert.equal(await hit('/API/Export/csv'), 429, 'route matching ignores case and covers sub-paths');
  } finally { await app.stop(); }
});

test('brute force: failed sign-ins per address', async () => {
  let reached = 0;
  const app = await start(Object.assign({ authLimit: { window: '5m', max: 3 } }, PROXY), (req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { reached++; res.statusCode = JSON.parse(body || '{}').password === 'right' ? 200 : 401; res.end(); });
  });
  try {
    const login = (ip, password, user) => request(app.port, { path: '/api/login', body: JSON.stringify({ email: user || 'ann@example.com', password }), headers: from(ip, { 'content-type': 'application/json' }) }).then((r) => r.status);
    assert.equal(await login('198.51.100.10', 'right'), 200);
    assert.deepEqual([await login('198.51.100.10', 'a'), await login('198.51.100.10', 'b'), await login('198.51.100.10', 'c')], [401, 401, 401]);
    const before = reached;
    assert.equal(await login('198.51.100.10', 'right'), 429, 'further attempts never reach the application');
    assert.equal(reached, before);
    assert.equal(await login('198.51.100.11', 'right'), 200, 'other addresses are unaffected');
    assert.equal((await request(app.port, { path: '/api/items', body: '{}', headers: from('198.51.100.10', { 'content-type': 'application/json' }) })).status, 401, 'other routes are not locked (the test handler answers 401 here)');
  } finally { await app.stop(); }
});

test('brute force: one account attacked from many addresses', async () => {
  const app = await start(Object.assign({ authLimit: { window: '5m', max: 100, accountMax: 4 }, rateLimit: false }, PROXY), (req, res) => {
    req.resume();
    req.on('end', () => { res.statusCode = 401; res.end(); });
  });
  try {
    // Every attempt uses a different password: one password across many accounts is spraying,
    // which is a different protection with its own test.
    let attempt = 0;
    const login = (ip, user, type) => {
      const json = type !== 'form';
      const password = 'p' + (attempt++);
      return request(app.port, { path: '/login', body: json ? JSON.stringify({ username: user, password }) : 'username=' + encodeURIComponent(user) + '&password=' + password, headers: from(ip, { 'content-type': json ? 'application/json' : 'application/x-www-form-urlencoded' }) }).then((r) => r.status);
    };
    for (let i = 0; i < 4; i++) assert.equal(await login('198.51.100.' + (20 + i), 'Bob'), 401);
    assert.equal(await login('198.51.100.99', 'bob'), 429, 'the account is throttled for everyone, whatever the spelling');
    assert.equal(await login('198.51.100.98', ' BOB ', 'form'), 429, 'also when sent as a form');
    assert.equal(await login('198.51.100.99', 'alice'), 401, 'other accounts are unaffected');
    assert.ok(app.reasons().includes('auth.account-throttled'));
  } finally { await app.stop(); }
});

test('brute force: sign-in attempts are capped even when the application answers 200', async () => {
  const app = await start(Object.assign({ authLimit: { attempts: 5, max: 100 }, rateLimit: false }, PROXY), (req, res) => { req.resume(); req.on('end', () => res.end('{"ok":false}')); });
  try {
    const login = (ip) => request(app.port, { path: '/auth/token', body: '{"user":"a","password":"b"}', headers: from(ip, { 'content-type': 'application/json' }) }).then((r) => r.status);
    const statuses = [];
    for (let i = 0; i < 7; i++) statuses.push(await login('198.51.100.30'));
    assert.deepEqual(statuses, [200, 200, 200, 200, 200, 429, 429]);
    assert.equal(await login('198.51.100.31'), 200);
  } finally { await app.stop(); }
  // and the application can report a failure itself
  let wallRef;
  const app2 = await start(Object.assign({ authLimit: { max: 2, attempts: 0 }, rateLimit: false }, PROXY), (req, res) => { req.resume(); req.on('end', () => { wallRef.recordAuthFailure(req, 'carol'); res.end('{"ok":false}'); }); });
  wallRef = app2.wall;
  try {
    const login = () => request(app2.port, { path: '/login', body: '{"password":"b"}', headers: from('198.51.100.40', { 'content-type': 'application/json' }) }).then((r) => r.status);
    assert.deepEqual([await login(), await login(), await login()], [200, 200, 429]);
  } finally { await app2.stop(); }
});

test('probing: a flood of not-found responses earns strikes', async () => {
  const app = await start(Object.assign({ probeLimit: { window: '1m', notFound: 10, strikes: 10 }, rateLimit: false }, PROXY), (req, res) => { res.statusCode = 404; res.end(); });
  try {
    let last = 0;
    for (let i = 0; i < 13; i++) last = (await request(app.port, { path: '/guess-' + i, headers: from('198.51.100.50') })).status;
    assert.equal(last, 403, 'the prober ends up banned');
    assert.equal(app.wall.isBanned('198.51.100.50'), true);
    assert.equal((await request(app.port, { path: '/x', headers: from('198.51.100.51') })).status, 404);
  } finally { await app.stop(); }
});

test('attackers are banned automatically, and bans can be managed', async () => {
  const app = await start(Object.assign({ rateLimit: false }, PROXY));
  const bans = [];
  app.wall.on('ban', (e) => bans.push(e));
  try {
    const ip = '198.51.100.60';
    assert.equal((await request(app.port, { path: ATTACK, headers: from(ip) })).status, 403);
    assert.equal(app.wall.isBanned(ip), false, 'one attempt is not yet a ban');
    assert.equal((await request(app.port, { path: ATTACK, headers: from(ip) })).status, 403);
    assert.equal(app.wall.isBanned(ip), true, 'two high-confidence attacks are');
    assert.equal(bans.length, 1);
    assert.equal(bans[0].key, ip);
    assert.ok(bans[0].untilMs - Date.now() > 9 * 60_000 && bans[0].untilMs - Date.now() <= 10 * 60_000, 'first ban lasts ten minutes');
    const eventsBefore = app.events.length;
    const r = await request(app.port, { path: '/harmless', headers: from(ip) });
    assert.equal(r.status, 403, 'everything from a banned source is refused');
    // A banned client is told nothing it could learn from: no countdown to the end of the ban,
    // no reason, the same answer every time.
    assert.equal(r.headers['retry-after'], undefined);
    assert.ok(!/ban/i.test(r.body), 'the body does not say why');
    assert.equal(app.events.length, eventsBefore, 'requests from banned sources are not logged one by one');
    assert.equal((await request(app.port, { path: '/harmless', headers: from('198.51.100.61') })).status, 200);
    assert.deepEqual(app.wall.bans().map((b) => b.key), [ip]);
    assert.equal(app.wall.unban(ip), true);
    assert.equal((await request(app.port, { path: '/harmless', headers: from(ip) })).status, 200);

    // manual bans, IPv6 by /64
    const until = app.wall.ban('2001:db8:5:6::1', '1h', 'abuse report');
    assert.ok(until - Date.now() > 59 * 60_000);
    assert.equal(app.wall.isBanned('2001:db8:5:6:ffff::2'), true, 'the whole /64 is banned');
    assert.equal(app.wall.isBanned('2001:db8:5:7::1'), false);
    assert.equal((await request(app.port, { path: '/', headers: from('2001:db8:5:6::99') })).status, 403);
    assert.throws(() => app.wall.ban('not-an-address'), /not an IP address/);
    app.wall.strike('198.51.100.62', 10, 'fraud signal from the application');
    assert.equal(app.wall.isBanned('198.51.100.62'), true);
  } finally { await app.stop(); }
});

test('private and loopback addresses are not banned unless asked for', async () => {
  let app = await start({ rateLimit: false });
  try {
    for (let i = 0; i < 4; i++) assert.equal((await request(app.port, { path: ATTACK })).status, 403);
    assert.equal((await request(app.port, { path: '/ok' })).status, 200, 'the test client on loopback is still served');
  } finally { await app.stop(); }
  app = await start({ rateLimit: false, ban: { banPrivate: true } });
  try {
    await request(app.port, { path: ATTACK });
    await request(app.port, { path: ATTACK });
    // A banned source that connects directly is dropped when it connects, before any request is read.
    const outcome = await request(app.port, { path: '/ok' }).then((r) => r.status, (e) => e.code || e.message);
    assert.ok(outcome === 403 || outcome === 'ECONNRESET' || outcome === 'socket hang up', String(outcome));
    assert.ok(app.wall.stats().bannedHits >= 1);
  } finally { await app.stop(); }
});

test('blocklist', async () => {
  const app = await start(Object.assign({ blocklist: ['198.51.100.128/25'], rateLimit: false }, PROXY));
  try {
    assert.equal((await request(app.port, { path: '/', headers: from('198.51.100.200') })).status, 403);
    assert.equal((await request(app.port, { path: '/', headers: from('198.51.100.100') })).status, 200);
  } finally { await app.stop(); }
});

test('cross-site forgery strikes nobody: the request came from a victim\'s browser', async () => {
  const app = await start(Object.assign({ rateLimit: false }, PROXY));
  try {
    for (let i = 0; i < 12; i++) {
      const r = await request(app.port, { path: '/transfer', body: '{}', headers: from('198.51.100.70', { 'content-type': 'application/json', cookie: 'sid=abc', 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' }) });
      assert.equal(r.status, 403);
    }
    assert.equal(app.wall.isBanned('198.51.100.70'), false);
  } finally { await app.stop(); }
});

test('budgets: cost-weighted limits for expensive operations', async () => {
  const app = await start({});
  try {
    const tokens = app.wall.budget('tokens', { limit: 1000, window: '1h' });
    assert.equal(tokens.consume('user-1', 600).allowed, true);
    assert.equal(tokens.consume('user-1', 300).remaining, 100);
    assert.equal(tokens.consume('user-1', 200).allowed, false, 'would exceed the budget');
    assert.equal(tokens.consume('user-2', 900).allowed, true);
    assert.ok(tokens.peek('user-1') >= 900);
    tokens.reset('user-1');
    assert.equal(tokens.consume('user-1', 1000).allowed, true);
    assert.equal(app.wall.budget('tokens', { limit: 5 }), tokens, 'a budget is created once per name');
    assert.throws(() => app.wall.budget('bad', { limit: 0 }), /positive limit/);
  } finally { await app.stop(); }
});
