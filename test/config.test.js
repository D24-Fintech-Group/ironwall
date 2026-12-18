'use strict';

// Every setting: modes, sensitivity, per-route overrides, validation of options, events and logging.

const test = require('node:test');
const assert = require('node:assert/strict');
const ironwall = require('..');
const { start } = require('./helpers/app');
const { request } = require('./helpers/http');
const { resolveConfig } = require('../lib/config');

const QUIET = { rateLimit: false, probeLimit: false, authLimit: false };
const XSS = '/?q=' + encodeURIComponent('<script>alert(1)</script>');
const SQLI_BODY = JSON.stringify({ q: "1' UNION SELECT password FROM users--" });
const JSON_TYPE = { 'content-type': 'application/json' };

test('defaults are block mode at strict sensitivity', () => {
  const cfg = resolveConfig();
  assert.equal(cfg.mode, 'block');
  assert.equal(cfg.sensitivity, 'strict');
  assert.equal(cfg.blockScore, 4);
  assert.equal(cfg.limits.body, 1048576);
  assert.equal(cfg.rateLimit.max, 300);
  assert.equal(cfg.ban.strikeLimit, 10);
  assert.equal(cfg.failOpen, true);
  const wall = ironwall({ log: false });
  assert.equal(wall.stats().mode, 'block');
  assert.equal(wall.stats().sensitivity, 'strict');
  wall.close();
});

test('monitor mode reports everything and refuses nothing', async () => {
  const app = await start(Object.assign({ mode: 'monitor', trustProxy: 'loopback', limits: { body: '1kb' } }, QUIET));
  const seen = [];
  app.wall.on('monitor', (e) => seen.push(e.reason));
  app.wall.on('block', () => assert.fail('nothing may be blocked in monitor mode'));
  try {
    const h = { 'x-forwarded-for': '198.51.100.9' };
    assert.equal((await request(app.port, { path: XSS, headers: h })).status, 200);
    let r = await request(app.port, { path: '/a', body: SQLI_BODY, headers: Object.assign({}, h, JSON_TYPE) });
    assert.equal(r.status, 200);
    assert.equal(r.json.body, SQLI_BODY, 'the body still reaches the application intact');
    assert.equal((await request(app.port, { path: '/.env', headers: h })).status, 200);
    assert.equal((await request(app.port, { method: 'TRACE', path: '/', headers: h })).status, 200);
    const big = JSON.stringify({ t: 'x'.repeat(5000) });
    r = await request(app.port, { path: '/a', body: big, headers: Object.assign({}, h, JSON_TYPE) });
    assert.equal(r.status, 200);
    assert.equal(r.json.length, big.length, 'an oversized body is reported and passed through whole');
    for (let i = 0; i < 5; i++) await request(app.port, { path: XSS, headers: h });
    assert.equal(app.wall.isBanned('198.51.100.9'), false, 'monitor mode bans nobody');
    assert.ok(seen.includes('xss.script-tag') && seen.includes('scanner.dotfile') && seen.includes('protocol.method') && seen.includes('body.too-large'));
    assert.ok(seen.some((x) => x.startsWith('sqli.')));
    assert.ok(app.events.every((e) => e.action === 'monitor'));
    const s = app.wall.stats();
    assert.equal(s.blocked, 0);
    assert.ok(s.monitored >= 9);
  } finally { await app.stop(); }
});

test('off mode does nothing at all', async () => {
  const app = await start(Object.assign({ mode: 'off' }, QUIET));
  try {
    const r = await request(app.port, { path: XSS });
    assert.equal(r.status, 200);
    assert.equal(r.headers['x-content-type-options'], undefined);
    assert.equal(app.events.length, 0);
    assert.equal(app.wall.stats().requests, 0);
  } finally { await app.stop(); }
});

test('sensitivity levels differ in how much evidence they need', async () => {
  const wall = ironwall({ log: false });
  // Find values by what the engine really scores, so the test does not depend on particular rules.
  const candidates = ['$(whoami)', 'x; sleep 5', '../x.txt', '`id`', 'see /etc/hosts', 'x && ls', 'http://localhost/', '<b>bold</b>', 'select name from users'];
  const byScore = {};
  for (const c of candidates) { const s = wall.check(c, 'query').score; if (byScore[s] === undefined) byScore[s] = c; }
  wall.close();
  assert.ok(byScore[4] !== undefined, 'need a value that scores exactly 4, have ' + JSON.stringify(byScore));
  assert.ok(byScore[3] !== undefined, 'need a value that scores exactly 3, have ' + JSON.stringify(byScore));
  const statusAt = async (sensitivity, value) => {
    const app = await start(Object.assign({ sensitivity }, QUIET));
    try { return (await request(app.port, { path: '/?q=' + encodeURIComponent(value) })).status; } finally { await app.stop(); }
  };
  assert.equal(await statusAt('balanced', byScore[4]), 200);
  assert.equal(await statusAt('strict', byScore[4]), 403);
  assert.equal(await statusAt('strict', byScore[3]), 200);
  assert.equal(await statusAt('paranoid', byScore[3]), 403);
  assert.equal(await statusAt('balanced', "1' UNION SELECT password FROM users--"), 403, 'clear attacks are refused at every level');
});

test('several weak signals in one request add up', async () => {
  const wall = ironwall({ log: false });
  const weak = ['../x.txt', '`id`', 'see /etc/hosts', 'x && ls', 'http://localhost/'].filter((c) => wall.check(c, 'query').score === 3).slice(0, 3);
  wall.close();
  assert.equal(weak.length, 3, 'need three values that score 3 each');
  const app = await start(QUIET);
  try {
    assert.equal((await request(app.port, { path: '/?a=' + encodeURIComponent(weak[0]) })).status, 200);
    const all = '/?' + weak.map((w, i) => 'p' + i + '=' + encodeURIComponent(w)).join('&');
    assert.equal((await request(app.port, { path: all })).status, 403);
    assert.ok(app.reasons().includes('rule.cumulative'));
  } finally { await app.stop(); }
});

test('per-route settings: mode, sensitivity, rules, skip', async () => {
  const app = await start(Object.assign({
    skip: ['/healthz', /^\/metrics$/],
    routes: [
      { path: '/webhooks', skip: true },
      { path: '/legacy', mode: 'monitor' },
      { path: '/internal', mode: 'off' },
      { path: '/cms/posts', methods: ['POST', 'PUT'], allowHtml: true },
      { path: '/search', rules: { disable: ['sqli'] } },
      { path: '/vault', sensitivity: 'paranoid' },
      { path: '/api/upload', limits: { body: '2kb' } }
    ]
  }, QUIET));
  try {
    const get = (p) => request(app.port, { path: p }).then((r) => r.status);
    const post = (p, body, method) => request(app.port, { method: method || 'POST', path: p, body: JSON.stringify(body), headers: JSON_TYPE }).then((r) => r.status);
    const xss = '?q=' + encodeURIComponent('<script>alert(1)</script>');
    assert.equal(await get('/' + xss), 403);
    assert.equal(await get('/healthz' + xss), 200, 'global skip');
    assert.equal(await get('/metrics' + xss), 200);
    assert.equal(await get('/metrics/x' + xss), 403, 'the regular expression is anchored by its author');
    assert.equal(await get('/webhooks/stripe' + xss), 200, 'route skip');
    assert.equal(await get('/legacy/page' + xss), 200, 'route in monitor mode');
    assert.ok(app.events.some((e) => e.action === 'monitor' && e.url.startsWith('/legacy')));
    assert.equal(await get('/internal/x' + xss), 200, 'route switched off');
    assert.equal(await get('/LEGACY/page' + xss), 200, 'route paths match without regard to case');

    // rich text: markup is allowed on this route, script execution still is not
    assert.equal(await post('/cms/posts', { body: '<p>Hello <b>world</b></p><img src="/a.png">' }), 200);
    assert.equal(await post('/cms/posts', { body: '<p onclick="steal()">x</p><script>alert(1)</script>' }), 403);
    assert.equal(await post('/cms/posts', { body: '<p>Hello <b>world</b></p><h2>Title</h2><table><tr><td>x</td></tr></table>' }, 'PATCH'), 200, 'plain markup scores below the threshold anyway');
    assert.equal(await post('/other', { body: '<iframe src="https://x.example"></iframe>' }), 403);

    assert.equal(await get('/search?q=' + encodeURIComponent("1' UNION SELECT password FROM users--")), 200, 'rule category disabled for this route');
    assert.equal(await get('/search' + xss), 403, 'other categories still apply there');
    assert.equal(await post('/api/upload', { t: 'x'.repeat(3000) }), 413, 'route body limit');
    assert.equal(await post('/api/other', { t: 'x'.repeat(3000) }), 200);

    const wall = ironwall({ log: false });
    const three = ['../x.txt', '`id`', 'see /etc/hosts', 'x && ls'].find((c) => wall.check(c, 'query').score === 3);
    wall.close();
    assert.ok(three !== undefined);
    assert.equal(await get('/vault?q=' + encodeURIComponent(three)), 403, 'paranoid route');
    assert.equal(await get('/elsewhere?q=' + encodeURIComponent(three)), 200);
  } finally { await app.stop(); }
});

test('rules can be disabled globally and custom rules added', async () => {
  const app = await start(Object.assign({
    rules: { disable: ['xss.script-tag', 'xss.html-tag', 'xss.js-probe', 'scanner'], extra: [{ id: 'custom.coupon-abuse', s: 5, lits: ['freebie-'], re: /freebie-\d{6}/, d: 'retired coupon format' }] }
  }, QUIET));
  try {
    assert.equal((await request(app.port, { path: XSS })).status, 200);
    assert.equal((await request(app.port, { path: '/?c=FREEBIE-123456' })).status, 403);
    assert.ok(app.wall.rules().some((r) => r.id === 'custom.coupon-abuse'));
    assert.ok(!app.wall.rules().some((r) => r.id === 'xss.script-tag'));
  } finally { await app.stop(); }
});

test('sections can be switched off one by one', async () => {
  const app = await start({ rateLimit: false, authLimit: false, probeLimit: false, ban: false, scanner: false, csrf: false, headers: false, cookies: false, leakGuard: false, graphql: false, uploads: false, websocket: false, llm: false, server: false, cacheDeception: false, openRedirect: 'off', protoCanary: false, inspectHeaders: false },
    (req, res) => { res.setHeader('set-cookie', 'sid=1'); if (req.url === '/err') { res.statusCode = 500; res.end('Error\n    at f (/srv/app/x.js:1:1)'); return; } res.end('ok'); });
  try {
    let r = await request(app.port, { path: '/wp-login.php' });
    assert.equal(r.status, 200, 'scanner traps off');
    assert.equal(r.headers['x-frame-options'], undefined);
    assert.deepEqual(r.headers['set-cookie'], ['sid=1']);
    r = await request(app.port, { path: '/err' });
    assert.ok(r.body.includes('/srv/app'));
    assert.equal((await request(app.port, { path: '/', headers: { 'x-test': '${jndi:ldap://x/a}' } })).status, 200, 'header inspection off');
    assert.equal((await request(app.port, { path: XSS })).status, 403, 'the rule engine itself stays on');
    assert.throws(() => app.wall.ban('198.51.100.1'), /disabled/);
  } finally { await app.stop(); }
});

test('unknown or malformed options are rejected at start-up', () => {
  const bad = [
    [{ sensitivty: 'strict' }, /unknown option "sensitivty"/],
    [{ mode: 'audit' }, /mode must be/],
    [{ sensitivity: 'high' }, /sensitivity must be/],
    [{ limits: { bodi: '1mb' } }, /unknown option "limits\.bodi"/],
    [{ limits: { body: 'huge' } }, /invalid size/],
    [{ rateLimit: { window: 'soon', max: 1 } }, /invalid duration/],
    [{ rateLimit: 5 }, /must be an object/],
    [{ routes: [{ mode: 'monitor' }] }, /path is required/],
    [{ routes: [{ path: '/a', mode: 'audit' }] }, /mode must be/],
    [{ routes: [{ path: '/a', sensitivity: 'max' }] }, /sensitivity must be/],
    [{ routes: [{ path: '/a', colour: 'red' }] }, /unknown option "routes\[0\]\.colour"/],
    [{ allowlist: ['999.1.1.1'] }, /invalid IP/],
    [{ methodOverride: 'maybe' }, /methodOverride/],
    [{ openRedirect: 'sometimes' }, /openRedirect/],
    [{ csrf: { mode: 'paranoid' } }, /csrf\.mode/],
    [{ onBlock: 'log it' }, /onBlock must be a function/],
    [{ log: 'file.txt' }, /log must be/],
    [{ skip: /x/g }, /g or y flag/],
    [{ rules: { extra: [{ id: 'x', s: 1, lits: ['a'], re: /a/ }] } }, /category\.name/],
    [{ authLimit: { paths: [] } }, /authLimit\.paths/],
    [[1, 2], /options must be an object/]
  ];
  for (const [opts, pattern] of bad) assert.throws(() => ironwall(opts), pattern, JSON.stringify(opts, (k, v) => (v instanceof RegExp ? String(v) : v)));
  // durations and sizes in both forms
  const cfg = resolveConfig({ limits: { body: 2048, upload: '2mb', bodyTimeout: 1500 }, rateLimit: { window: '30s', max: 10 } });
  assert.equal(cfg.limits.body, 2048);
  assert.equal(cfg.limits.upload, 2 * 1048576);
  assert.equal(cfg.limits.bodyTimeoutMs, 1500);
  assert.equal(cfg.rateLimit.windowMs, 30000);
});

test('events, onBlock and the incident reference', async () => {
  const hooked = [];
  const app = await start(Object.assign({ onBlock: (event, req) => hooked.push([event.reason, req.method]) }, QUIET));
  const emitted = [];
  app.wall.on('block', (e) => emitted.push(e));
  try {
    const r = await request(app.port, { path: XSS, headers: { accept: 'application/json' } });
    assert.equal(emitted.length, 1);
    const e = emitted[0];
    assert.equal(e.id, r.json.id, 'the reference shown to the client identifies the log entry');
    assert.equal(e.action, 'block');
    assert.equal(e.reason, 'xss.script-tag');
    assert.equal(e.ip, '127.0.0.1');
    assert.equal(e.method, 'GET');
    assert.ok(e.score >= 5);
    assert.ok(e.matches.some((m) => m.rule === 'xss.script-tag' && m.location === 'query' && m.parameter === 'q'));
    const { logSafe } = require('../lib/util');
    assert.equal(logSafe('evil\u001b[31m\r\nGET /admin 200', 100), 'evil?[31m??GET /admin 200', 'control characters never reach a log line');
    assert.equal(logSafe('x'.repeat(500), 10).length, 11);
    assert.ok(!Number.isNaN(Date.parse(e.time)));
    assert.deepEqual(hooked, [['xss.script-tag', 'GET']]);
    assert.deepEqual(app.wall.info({}), null);
  } finally { await app.stop(); }
});

test('the default logger writes JSON lines and cannot be flooded', () => {
  const wall = ironwall({});
  const lines = [];
  const original = console.warn;
  console.warn = (line) => lines.push(line);
  try {
    for (let i = 0; i < 200; i++) wall.guard._log({ action: 'block', reason: 'test.flood', n: i });
  } finally { console.warn = original; wall.close(); }
  assert.ok(lines.length >= 1 && lines.length <= 45, 'at most about twenty lines a second, got ' + lines.length);
  assert.ok(lines[0].startsWith('[ironwall] {'));
  assert.equal(JSON.parse(lines[0].slice(11)).reason, 'test.flood');
});

test('an internal failure lets the request through by default, or refuses it when configured', async () => {
  const boom = { id: 'custom.boom', s: 5, lits: ['explode'], re: /explode/, post: () => { throw new Error('rule failure'); }, d: 'throws on purpose' };
  let app = await start(Object.assign({ rules: { extra: [boom] }, log: false }, QUIET));
  try {
    assert.equal((await request(app.port, { path: '/?q=explode' })).status, 200);
    assert.equal((await request(app.port, { path: '/a', body: JSON.stringify({ q: 'explode' }), headers: JSON_TYPE })).status, 200);
    assert.ok(app.wall.stats().faults >= 2);
  } finally { await app.stop(); }
  app = await start(Object.assign({ rules: { extra: [boom] }, failOpen: false, log: false }, QUIET));
  try {
    assert.equal((await request(app.port, { path: '/?q=explode' })).status, 500);
    assert.equal((await request(app.port, { path: '/a', body: JSON.stringify({ q: 'explode' }), headers: JSON_TYPE })).status, 500);
    assert.equal((await request(app.port, { path: '/fine' })).status, 200);
  } finally { await app.stop(); }
});

test('check() and checkData() inspect values that did not arrive over HTTP', () => {
  const wall = ironwall({ log: false });
  try {
    assert.equal(wall.check('hello world').blocked, false);
    const r = wall.check("1' OR '1'='1");
    assert.equal(r.blocked, true);
    assert.ok(r.matches.length >= 1 && r.matches[0].rule.startsWith('sqli.'));
    assert.equal(wall.checkData({ job: 'resize', file: 'photo.png', meta: { w: 100 } }).blocked, false);
    const d = wall.checkData({ job: 'resize', args: ['photo.png; rm -rf /tmp/x'] });
    assert.equal(d.blocked, true);
    assert.ok(d.reason.startsWith('cmdi.'));
    assert.equal(wall.checkData({ __proto__: null, constructor: { prototype: { polluted: 1 } } }).blocked, true);
  } finally { wall.close(); }
});
