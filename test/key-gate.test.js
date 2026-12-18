'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { start } = require('./helpers/app');
const { request } = require('./helpers/http');
const { placeholderKey, basicCredential } = require('../lib/auth/tokens');

const QUIET = { trustProxy: ['127.0.0.1'], rateLimit: false, probeLimit: false, authLimit: false };
const basic = (user, pass) => 'Basic ' + Buffer.from(user + ':' + pass).toString('base64');
const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');

/** One GET per client address, so that no assertion inherits another one's strikes. */
let client = 0;
const get = (app, headers) => request(app.port, {
  path: '/api/items',
  headers: Object.assign({ 'x-forwarded-for': '198.51.100.' + ((client++ % 200) + 10) }, headers)
}).then((r) => r.status);

const PLACEHOLDERS = ['', 'changeme', 'test', 'null', 'undefined', 'true', 'YOUR_API_KEY', 'placeholder'];
const TEMPLATES = ['<api-key>', '<YOUR TOKEN HERE>', '${API_KEY}', '${env.SECRET}'];
const REDACTED = ['sk_live_xxxxxxxxxxxx', 'ghp_xxxxxxxx', 'AKIAxxxxxxxxxxxx', 'xoxb-xxxxxxxx', 'aaaaaaaaaaaaaaaaaaaa', 'xxxxxx'];

test('an injection payload inside a Basic credential is refused', async () => {
  const app = await start(QUIET);
  try {
    assert.equal(await get(app, { authorization: basic('admin', "' OR 1=1--") }), 401, 'the password half is read by the application too');
    assert.equal(await get(app, { authorization: basic('admin', '" or ""="') }), 401);
    assert.ok(app.reasons().every((r) => r === 'auth.credential-injection'), JSON.stringify(app.reasons()));
    // The user name half is handed to the core header rules, which answer for themselves.
    assert.equal(await get(app, { authorization: basic("' OR '1'='1", 'pw') }), 403);
    // What a browser sends after a WWW-Authenticate prompt is left alone, whatever the password is.
    assert.equal(await get(app, { authorization: basic('ann', 'pw') }), 200);
    assert.equal(await get(app, { authorization: basic('ada.lovelace@example.com', 'c0rrect horse battery') }), 200);
    assert.equal(await get(app, { authorization: basic("o'brien", 'Tr0ub4dor&3') }), 200, 'an apostrophe in a name is not an injection');
  } finally { await app.stop(); }
});

test('a credential that cannot be valid is refused', async () => {
  const app = await start(QUIET);
  try {
    for (const value of PLACEHOLDERS.concat(TEMPLATES, REDACTED)) {
      assert.equal(await get(app, { 'x-api-key': value }), 401, 'x-api-key: ' + JSON.stringify(value));
    }
    for (const value of ['changeme', '${API_KEY}', 'aaaaaaaaaaaaaaaaaaaa', '']) {
      assert.equal(await get(app, { authorization: 'Bearer ' + value }), 401, 'bearer ' + JSON.stringify(value));
    }
    assert.equal(await get(app, { authorization: 'Bearer' }), 401, 'a scheme with nothing behind it');
    for (const name of ['x-auth-token', 'x-access-token', 'apikey']) {
      assert.equal(await get(app, { [name]: 'YOUR_API_KEY' }), 401, name);
    }
    assert.ok(app.reasons().every((r) => r === 'auth.placeholder-key'), JSON.stringify(app.reasons()));
  } finally { await app.stop(); }
});

test('a credential that may be real is accepted', async () => {
  const app = await start(QUIET);
  const jwt = b64({ alg: 'HS256', typ: 'JWT', kid: '2025-03' }) + '.' +
    b64({ sub: 'u-8812', iss: 'https://app.example', exp: Math.floor(Date.now() / 1000) + 3600 }) + '.' +
    'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  try {
    assert.equal(await get(app, { authorization: 'Bearer 7Qk2Lm9ZpR4tXwY1aB6cD8eF0gH3jK5nM7qS2vU4' }), 200, 'an opaque 40-character token');
    assert.equal(await get(app, { 'x-api-key': '9f3b1c7d2e4a6085bd91c3f27a5e0d48' }), 200, '32 random hex characters');
    assert.equal(await get(app, { authorization: 'Bearer ' + jwt }), 200, 'a signed, unexpired JWT');
    assert.equal(await get(app, {}), 200, 'no credential at all is not a placeholder');
    assert.deepEqual(app.reasons(), []);
  } finally { await app.stop(); }
});

test('an address that keeps presenting unusable keys is banned', async () => {
  const app = await start(QUIET);
  const scanner = '198.51.100.240';
  const user = '198.51.100.241';
  try {
    for (let i = 0; i < 4; i++) {
      const status = await request(app.port, { path: '/api/items', headers: { 'x-forwarded-for': scanner, 'x-api-key': 'sk_live_xxxxxxxxxxxx' } }).then((r) => r.status);
      assert.ok(status === 401 || status === 403, 'attempt ' + i + ' answered ' + status);
    }
    assert.equal(app.wall.isBanned(scanner), true, 'four placeholder keys pass the default strike limit of ten');
    for (let i = 0; i < 6; i++) {
      assert.equal(await request(app.port, { path: '/api/items', headers: { 'x-forwarded-for': user, 'x-api-key': '9f3b1c7d2e4a6085bd91c3f27a5e0d48' } }).then((r) => r.status), 200);
    }
    assert.equal(app.wall.isBanned(user), false);
  } finally { await app.stop(); }
});

test('what counts as an unusable credential is exact', () => {
  assert.equal(placeholderKey('Bearer aaaaa'), '', 'five repetitions is not a redaction');
  assert.equal(placeholderKey('tester'), '', 'a placeholder is the whole value, never a part of it');
  assert.equal(placeholderKey('sk_live_' + 'Qp7vN2mKdR8sXwTzLbYc3Hja' + 'aaaaaa'), '', 'a key that happens to end in a run');
  assert.equal(placeholderKey('<p>hello</p>'), '', 'markup is not a template: it is an injection, for the rules to judge');
  assert.notEqual(placeholderKey('<YOUR TOKEN HERE>'), '');
  assert.equal(placeholderKey('Basic ' + Buffer.from('ann:pw').toString('base64')), '', 'a Basic credential is not one chosen value');
  assert.equal(placeholderKey('Negotiate YIIZ'), '');
  assert.notEqual(placeholderKey(' CHANGEME '), '', 'case and surrounding space do not hide it');
  assert.notEqual(placeholderKey('Bearer xxxxxxxxxxxx'), '');
  assert.notEqual(placeholderKey(''), '');
  assert.deepEqual(basicCredential('Basic ' + Buffer.from('ann:p:w').toString('base64'), 340), { user: 'ann', pass: 'p:w' });
  assert.equal(basicCredential('Bearer abc', 340), null);
  // A credential longer than the decoding bound is cut, never grown: the work stays fixed.
  const long = basicCredential('Basic ' + Buffer.from('u:' + 'p'.repeat(4000)).toString('base64'), 340);
  assert.ok(long.pass.length < 300, 'decoded ' + long.pass.length + ' characters');
});
