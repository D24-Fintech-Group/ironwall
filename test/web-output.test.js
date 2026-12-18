'use strict';

const test = require('node:test');
const assert = require('node:assert');

const list = require('../lib/core/list');
const mod = require('../lib/modules/web');
if (!list.includes(mod)) list.push(mod);

const { start } = require('./helpers/app');
const { request } = require('./helpers/http');

const HTML = { 'content-type': 'text/html; charset=utf-8' };
const JSON_TYPE = { 'content-type': 'application/json' };

function app(options, handler) { return start(Object.assign({}, options), handler); }

test('cross-origin isolation is added to this application own answers and never over its own headers', async () => {
  const srv = await app({}, (req, res) => {
    if (req.url === '/html') { res.setHeader('content-type', HTML['content-type']); res.end('<p>hi</p>'); return; }
    if (req.url === '/json') { res.setHeader('content-type', 'application/json'); res.end('{"a":1}'); return; }
    if (req.url === '/asset.js') { res.setHeader('content-type', 'application/javascript'); res.end('export const a = 1;'); return; }
    if (req.url === '/own') { res.setHeader('content-type', 'application/json'); res.setHeader('cross-origin-resource-policy', 'cross-origin'); res.end('{}'); return; }
    res.end('x');
  });
  try {
    let r = await request(srv.port, { path: '/html' });
    assert.equal(r.headers['cross-origin-resource-policy'], 'same-origin');
    r = await request(srv.port, { path: '/json' });
    assert.equal(r.headers['cross-origin-resource-policy'], 'same-origin');
    r = await request(srv.port, { path: '/asset.js' });
    assert.equal(r.headers['cross-origin-resource-policy'], undefined, 'a script may be loaded by another page on purpose');
    r = await request(srv.port, { path: '/own' });
    assert.equal(r.headers['cross-origin-resource-policy'], 'cross-origin', 'what the application set is kept');
  } finally { await srv.stop(); }
});

test('a permissions policy and an embedder policy are named at startup and sent once asked for', async () => {
  const silent = await app({}, (req, res) => { res.setHeader('content-type', HTML['content-type']); res.end('<p>hi</p>'); });
  try {
    const decisions = silent.wall.report().decisions.filter((d) => d.module === 'web').map((d) => d.id);
    assert.ok(decisions.includes('web.permissions-policy'));
    assert.ok(decisions.includes('web.coep'));
    const suggestion = silent.wall.report().decisions.find((d) => d.id === 'web.permissions-policy').suggestion;
    assert.match(suggestion, /^Permissions-Policy: .*camera=\(\)/, 'the decision names the exact header');
    const r = await request(silent.port, { path: '/' });
    assert.equal(r.headers['permissions-policy'], undefined, 'nothing is sent that could switch off a feature the application uses');
  } finally { await silent.stop(); }

  const asked = await app({ web: { permissionsPolicy: true, coep: true } }, (req, res) => {
    if (req.url === '/own') { res.setHeader('content-type', HTML['content-type']); res.setHeader('permissions-policy', 'camera=(self)'); res.end('<p>hi</p>'); return; }
    res.setHeader('content-type', HTML['content-type']);
    res.end('<p>hi</p>');
  });
  try {
    let r = await request(asked.port, { path: '/' });
    assert.match(r.headers['permissions-policy'], /camera=\(\)/);
    assert.equal(r.headers['cross-origin-embedder-policy'], 'require-corp');
    r = await request(asked.port, { path: '/own' });
    assert.equal(r.headers['permissions-policy'], 'camera=(self)', 'the application policy is kept');
  } finally { await asked.stop(); }
});

test('cookies the browser would drop are completed, and the application cookies are left as they are', async () => {
  const srv = await app({}, (req, res) => {
    if (req.url === '/host') { res.setHeader('set-cookie', '__Host-sid=abc'); res.end('x'); return; }
    if (req.url === '/none') { res.setHeader('set-cookie', 'partner=1; SameSite=None'); res.end('x'); return; }
    if (req.url === '/complete') { res.setHeader('set-cookie', '__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax'); res.end('x'); return; }
    if (req.url === '/conflict') { res.setHeader('set-cookie', '__Host-sid=abc; Path=/; Secure; Domain=example.com'); res.end('x'); return; }
    if (req.url === '/plain') { res.setHeader('set-cookie', 'theme=dark; Path=/; Max-Age=600'); res.end('x'); return; }
    res.end('x');
  });
  try {
    let r = await request(srv.port, { path: '/host' });
    assert.deepEqual(r.headers['set-cookie'], ['__Host-sid=abc; SameSite=Lax; HttpOnly; Secure; Path=/'], 'the prefix requires Secure and Path=/');
    r = await request(srv.port, { path: '/none' });
    assert.ok(/;\s*Secure/.test(r.headers['set-cookie'][0]), 'SameSite=None without Secure is dropped by browsers');
    r = await request(srv.port, { path: '/complete' });
    assert.deepEqual(r.headers['set-cookie'], ['__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax'], 'a correct cookie is untouched');
    r = await request(srv.port, { path: '/conflict' });
    // Attributes that cannot change which host or path the cookie belongs to may still be added;
    // the scope the application chose is never touched, and the conflict is reported.
    const conflicted = r.headers['set-cookie'][0];
    assert.ok(conflicted.startsWith('__Host-sid=abc; Path=/; Secure; Domain=example.com'), conflicted);
    assert.equal((conflicted.match(/Domain=/g) || []).length, 1, 'a cookie is never rescoped');
    assert.ok(!/Path=\/[^;]/.test(conflicted), 'the path is left as it was');
    assert.ok(srv.wall.web.findings()['web.cookie-prefix-conflict'] >= 1, 'it is reported instead');
    r = await request(srv.port, { path: '/plain' });
    assert.deepEqual(r.headers['set-cookie'], ['theme=dark; Path=/; Max-Age=600; SameSite=Lax'], 'an ordinary cookie keeps its own attributes');
  } finally { await srv.stop(); }
});

test('an answer that hands out a session is never storable, and other signed-in answers are reported', async () => {
  const srv = await app({}, (req, res) => {
    if (req.url === '/login') { res.setHeader('set-cookie', 'sessionid=abc; Path=/'); res.end('{"ok":true}'); return; }
    if (req.url === '/own') { res.setHeader('cache-control', 'private, max-age=30'); res.setHeader('content-type', 'application/json'); res.end('{}'); return; }
    if (req.url === '/public') { res.setHeader('cache-control', 'public, max-age=600'); res.setHeader('content-type', 'application/json'); res.end('{}'); return; }
    res.setHeader('content-type', 'application/json');
    res.end('{"me":1}');
  });
  try {
    let r = await request(srv.port, { path: '/login', method: 'POST', body: '{}', headers: JSON_TYPE });
    assert.equal(r.headers['cache-control'], 'no-store');
    r = await request(srv.port, { path: '/me', headers: { cookie: 'sessionid=abc' } });
    assert.equal(r.headers['cache-control'], undefined, 'nothing is sent until the team says what a shared cache may do');
    assert.ok(srv.wall.web.findings()['web.cache-credentialed'] >= 1);
    r = await request(srv.port, { path: '/own', headers: { cookie: 'sessionid=abc' } });
    assert.equal(r.headers['cache-control'], 'private, max-age=30', 'what the application set is kept');
    r = await request(srv.port, { path: '/public', headers: { cookie: 'sessionid=abc' } });
    assert.equal(r.headers['cache-control'], 'public, max-age=600');
    assert.ok(srv.wall.web.findings()['web.cache-public-credentialed'] >= 1);
  } finally { await srv.stop(); }

  const asked = await app({ web: { credentialedCache: true } }, (req, res) => { res.setHeader('content-type', 'application/json'); res.end('{"me":1}'); });
  try {
    const r = await request(asked.port, { path: '/me', headers: { cookie: 'sessionid=abc' } });
    assert.equal(r.headers['cache-control'], 'private, no-store');
  } finally { await asked.stop(); }
});

test('a value from a header no cache keys on, coming back in the answer, is reported', async () => {
  const handler = (req, res) => {
    const host = req.headers['x-forwarded-host'] || req.headers.host;
    if (req.url === '/go') { res.statusCode = 302; res.setHeader('location', 'https://' + host + '/next'); res.end(); return; }
    res.end('x');
  };
  // By default the header never reaches the handler, so the poisoning cannot happen at all.
  const stripped = await app({}, handler);
  try {
    const r = await request(stripped.port, { path: '/go', headers: { 'x-forwarded-host': 'evil.example.net' } });
    assert.ok(!String(r.headers.location).includes('evil.example.net'), 'the forged host reached the handler');
  } finally { await stripped.stop(); }

  // An application that asks to keep the header is told when its answer repeats one.
  const srv = await app({ forwardedHost: 'allow' }, handler);
  try {
    await request(srv.port, { path: '/go', headers: { 'x-forwarded-host': 'evil.example.net' } });
    assert.ok(srv.wall.web.findings()['web.cache-unkeyed-input'] >= 1);
    const before = srv.wall.web.findings()['web.redirect-external'] || 0;
    await request(srv.port, { path: '/go' });
    assert.equal(srv.wall.web.findings()['web.redirect-external'] || 0, before, 'an ordinary redirect says nothing');
  } finally { await srv.stop(); }
});

test('a redirect off this site built from a request value is reported with its target', async () => {
  const srv = await app({}, (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const next = url.searchParams.get('next');
    if (next !== null) { res.statusCode = 302; res.setHeader('location', next); res.end(); return; }
    res.end('x');
  });
  try {
    await request(srv.port, { path: '/login?next=https://evil.example.net/pay' });
    const events = srv.events.filter((e) => e.reason === 'web.redirect-external');
    assert.equal(events.length, 1);
    assert.match(events[0].detail, /evil\.example\.net/);
    await request(srv.port, { path: '/login?next=/dashboard' });
    assert.equal(srv.events.filter((e) => e.reason === 'web.redirect-external').length, 1, 'a redirect inside the site is ordinary');
  } finally { await srv.stop(); }
});

test('a nonce the application asks for reaches the policy of that one response', async () => {
  let seen = '';
  const srv = await app({}, (req, res) => {
    res.setHeader('content-type', HTML['content-type']);
    seen = res.statusCode === 200 ? srv.wall.web.nonce(res) : '';
    res.end('<script nonce="' + seen + '">1</script>');
  });
  try {
    const r = await request(srv.port, { path: '/' });
    assert.ok(seen.length >= 20);
    assert.ok(r.headers['content-security-policy'].indexOf("'nonce-" + seen + "'") !== -1, 'the policy carries this response nonce');
    assert.match(r.headers['content-security-policy'], /object-src 'none'/, 'the defaults are still there');
    const second = await request(srv.port, { path: '/' });
    assert.notEqual(second.headers['content-security-policy'], r.headers['content-security-policy'], 'a nonce is used once');
  } finally { await srv.stop(); }
});

test('a policy that allows inline script is reported, and the startup decision names the policy to send', async () => {
  const srv = await app({}, (req, res) => {
    res.setHeader('content-type', HTML['content-type']);
    res.setHeader('content-security-policy', "default-src 'self'; script-src 'self' 'unsafe-inline'");
    res.end('<p>hi</p>');
  });
  try {
    const r = await request(srv.port, { path: '/' });
    assert.equal(r.headers['content-security-policy'], "default-src 'self'; script-src 'self' 'unsafe-inline'", 'the policy is never rewritten');
    assert.ok(srv.wall.web.findings()['web.csp-weak'] >= 1);
    const decision = srv.wall.report().decisions.find((d) => d.id === 'web.csp-script-src');
    assert.match(decision.suggestion, /script-src 'self'/);
  } finally { await srv.stop(); }
});
