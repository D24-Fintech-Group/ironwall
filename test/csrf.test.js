'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { start } = require('./helpers/app');
const { request } = require('./helpers/http');
const { checkCsrf, issueToken, verifyToken } = require('../lib/csrf');

const SECRET = Buffer.from('a-secret-that-only-this-process-knows');
const tokenSection = (over) => Object.assign({ cookie: 'ironwall.csrf', header: 'x-csrf-token', field: '_csrf', ttlMs: 43200000, secret: SECRET }, over);
const policy = (over) => Object.assign({ mode: 'auto', origins: new Set(), hostMatch: null, exclude: null, sameSite: 'allow', referer: true, token: null }, over);
const ctxFor = (over) => Object.assign({ pathDecoded: '/account/email', hostHeader: 'app.example', host: 'app.example' }, over);
const req = (headers, method) => ({ method: method || 'POST', headers });

const QUIET = { rateLimit: false, probeLimit: false, authLimit: false };
const post = (app, headers, method, path) => request(app.port, { method: method || 'POST', path: path || '/account/email', body: '{"email":"x@example.com"}', headers: Object.assign({ 'content-type': 'application/json' }, headers) }).then((r) => r.status);

test('cross-site state-changing requests that carry the user\'s cookies are refused', async () => {
  const app = await start(QUIET);
  try {
    const cookie = { cookie: 'sessionid=abc' };
    const host = '127.0.0.1:' + app.port;
    // what browsers send
    assert.equal(await post(app, Object.assign({ 'sec-fetch-site': 'same-origin' }, cookie)), 200);
    assert.equal(await post(app, Object.assign({ 'sec-fetch-site': 'none' }, cookie)), 200, 'typed address, bookmark');
    assert.equal(await post(app, Object.assign({ 'sec-fetch-site': 'same-site' }, cookie)), 200);
    assert.equal(await post(app, Object.assign({ 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' }, cookie)), 403);
    assert.equal(await post(app, Object.assign({ 'sec-fetch-site': 'cross-site' }, cookie)), 403);
    // older browsers: Origin only
    assert.equal(await post(app, Object.assign({ origin: 'http://' + host }, cookie)), 200);
    assert.equal(await post(app, Object.assign({ origin: 'https://evil.example' }, cookie)), 403);
    assert.equal(await post(app, Object.assign({ origin: 'null' }, cookie)), 403, 'sandboxed frames and data: pages');
    assert.equal(await post(app, Object.assign({ origin: 'http://' + host + '.evil.example' }, cookie)), 403, 'look-alike host');
    // every state-changing method
    for (const m of ['PUT', 'PATCH', 'DELETE']) assert.equal(await post(app, Object.assign({ 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' }, cookie), m), 403, m);
    // HTTP authentication is ambient too
    assert.equal(await post(app, { authorization: 'Basic ' + Buffer.from('ann:pw').toString('base64'), origin: 'https://evil.example' }), 403);
    // Advice about the answer (cache and cookie attributes) is reported in learn alongside; what
    // decided these requests is nothing but the forgery check.
    assert.ok(app.events.filter((e) => e.state !== 'learn').every((e) => e.reason.startsWith('csrf.')), JSON.stringify(app.reasons()));
  } finally { await app.stop(); }
});

test('requests that cannot be forgeries are left alone', async () => {
  const app = await start(QUIET);
  try {
    // no ambient credentials: nothing to ride on
    assert.equal(await post(app, { 'sec-fetch-site': 'cross-site', origin: 'https://partner.example' }), 200, 'public API call from another site');
    assert.equal(await post(app, { authorization: 'Bearer abc.def.ghi', 'sec-fetch-site': 'cross-site', origin: 'https://app.example' }), 200, 'token set by script, not by the browser');
    // not a browser
    assert.equal(await post(app, { cookie: 'sessionid=abc' }), 200, 'server-to-server client with a cookie jar');
    // safe methods
    const get = await request(app.port, { path: '/page', headers: { cookie: 'sessionid=abc', 'sec-fetch-site': 'cross-site' } });
    assert.equal(get.status, 200, 'following a link from another site');
    assert.equal(app.events.filter((e) => e.state !== 'learn').length, 0, JSON.stringify(app.reasons()));
  } finally { await app.stop(); }
});

test('a Referer is used when the browser sends no Sec-Fetch-Site and no Origin', async () => {
  const app = await start(QUIET);
  try {
    const cookie = { cookie: 'sessionid=abc' };
    const host = '127.0.0.1:' + app.port;
    assert.equal(await post(app, Object.assign({ referer: 'http://' + host + '/settings' }, cookie)), 200, 'the application\'s own page');
    assert.equal(await post(app, Object.assign({ referer: 'https://evil.example/attack.html' }, cookie)), 403);
    assert.equal(await post(app, Object.assign({ referer: 'https://' + host + '.evil.example/x' }, cookie)), 403, 'look-alike host');
    assert.deepEqual(app.reasons(), ['csrf.cross-site-referer', 'csrf.cross-site-referer']);
    // A header that is present wins over the fallback.
    assert.equal(await post(app, Object.assign({ 'sec-fetch-site': 'same-origin', referer: 'https://evil.example/' }, cookie)), 200);
    assert.equal(await post(app, Object.assign({ origin: 'http://' + host, referer: 'https://evil.example/' }, cookie)), 200);
  } finally { await app.stop(); }
});

test('the Referer fallback judges only what it can read', () => {
  const c = policy();
  const ctx = ctxFor();
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: 'https://app.example/page' }), ctx, c), null);
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: 'HTTPS://APP.EXAMPLE/Page' }), ctx, c), null, 'case does not matter');
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: '/relative/page' }), ctx, c).id, 'csrf.opaque-referer', 'a browser always names an absolute origin');
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: 'null/pay' }), ctx, c).id, 'csrf.opaque-referer');
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: '/relative/page' }), ctx, c).strikes, 0, 'a broken Referer is not proof of an attacker');
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: '/relative/page' }), ctx, policy({ referer: false })), null, 'fallback turned off');
  assert.equal(checkCsrf(req({ referer: '/relative/page' }), ctx, c), null, 'no ambient credentials');
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: '' }), ctx, c), null);
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: 'https://evil.example/' }), ctx, c).id, 'csrf.cross-site-referer');
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: 'https://evil.example/' }, 'GET'), ctx, c), null, 'safe method');
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: 'https://evil.example/' }), ctx, policy({ referer: false })), null, 'fallback turned off');
  assert.equal(checkCsrf(req({ referer: 'https://evil.example/' }), ctx, c), null, 'no ambient credentials');
  assert.equal(checkCsrf(req({ referer: 'https://evil.example/' }), ctx, policy({ mode: 'strict' })).id, 'csrf.cross-site-referer');
});

test('no cross-site verdict counts towards a ban', () => {
  const c = policy();
  const ctx = ctxFor();
  assert.equal(checkCsrf(req({ cookie: 's=1', origin: 'https://evil.example' }), ctx, c).strikes, 0, 'the address is the victim browser');
  assert.equal(checkCsrf(req({ cookie: 's=1', origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' }), ctx, c).strikes, 0);
  assert.equal(checkCsrf(req({ cookie: 's=1', origin: 'null' }), ctx, c).strikes, 0, 'sandboxed iframes send an opaque origin');
  assert.equal(checkCsrf(req({ cookie: 's=1', 'sec-fetch-site': 'cross-site' }), ctx, c).strikes, 0, 'no origin named');
  assert.equal(checkCsrf(req({ cookie: 's=1', referer: 'https://evil.example/' }), ctx, c).strikes, 0, 'the Referer is advisory');
  const tok = policy({ mode: 'token', token: tokenSection() });
  assert.equal(checkCsrf(req({ cookie: 'ironwall.csrf=' + issueToken(tok).token, 'x-csrf-token': 'stale.1.2' }), ctx, tok).strikes, 0, 'a stale tab is not an attacker');
});

test('forged cross-site posts are refused for ever and ban nobody', async () => {
  const app = await start(Object.assign({ trustProxy: ['127.0.0.1'] }, QUIET));
  const forger = '198.51.100.7';
  const plain = '198.51.100.8';
  try {
    for (let i = 0; i < 12; i++) {
      assert.equal(await post(app, { 'x-forwarded-for': forger, cookie: 'sessionid=abc', origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' }), 403);
    }
    // The browser that sent them belongs to a victim who visited the attacker's page. Banning it
    // would let any popular page have this application's own visitors locked out.
    assert.equal(app.wall.isBanned(forger), false);
    // The same volume from a client that simply says nothing about where it came from: old clients
    // and privacy tooling do this, so it is neither refused nor counted.
    for (let i = 0; i < 12; i++) assert.equal(await post(app, { 'x-forwarded-for': plain }), 200);
    assert.equal(app.wall.isBanned(plain), false);
  } finally { await app.stop(); }
});

test('a stale double-submit token never bans the tab that holds it', async () => {
  const app = await start(Object.assign({ csrf: { mode: 'token', token: { secret: 'a-secret-at-least-16-chars' } }, trustProxy: ['127.0.0.1'] }, QUIET));
  const user = '198.51.100.9';
  try {
    for (let i = 0; i < 12; i++) {
      assert.equal(await post(app, { 'x-forwarded-for': user, cookie: 'sessionid=abc; ironwall.csrf=stale.1.2', 'x-csrf-token': 'stale.1.2' }), 403);
    }
    assert.equal(app.wall.isBanned(user), false);
  } finally { await app.stop(); }
});

test('a double-submit token is minted, carried in a cookie and echoed back', () => {
  const c = policy({ mode: 'token', token: tokenSection() });
  const { token, cookie } = issueToken(c);
  assert.match(cookie, /^ironwall\.csrf=/);
  assert.ok(cookie.includes(token), 'the cookie carries the value the page has to echo');
  assert.match(cookie, /Path=\/;/);
  assert.match(cookie, /SameSite=Lax/);
  assert.ok(!/HttpOnly/i.test(cookie), 'the page has to be able to read it');
  assert.notEqual(issueToken(c).token, token, 'every token is fresh');

  const jar = 'sessionid=abc; ironwall.csrf=' + token;
  // Presented in the header, or in the form field.
  assert.equal(verifyToken(c, req({ cookie: jar, 'x-csrf-token': token })), null);
  assert.equal(verifyToken(c, req({ cookie: jar }), { _csrf: token }), null);
  // Missing, mismatched, forged and expired are all refused.
  assert.equal(verifyToken(c, req({ cookie: jar })).id, 'csrf.token-missing');
  assert.equal(verifyToken(c, req({ 'x-csrf-token': token })).id, 'csrf.token-missing');
  assert.equal(verifyToken(c, req({ cookie: jar, 'x-csrf-token': issueToken(c).token })).id, 'csrf.token-invalid', 'two valid halves of different pairs');
  const forged = token.slice(0, token.lastIndexOf('.') + 1) + 'A'.repeat(43);
  assert.equal(verifyToken(c, req({ cookie: 'ironwall.csrf=' + forged, 'x-csrf-token': forged })).id, 'csrf.token-invalid');
  const other = issueToken(policy({ token: tokenSection({ secret: Buffer.from('another process') }) })).token;
  assert.equal(verifyToken(c, req({ cookie: 'ironwall.csrf=' + other, 'x-csrf-token': other })).id, 'csrf.token-invalid', 'signed with a different secret');
  const expired = issueToken(policy({ token: tokenSection({ ttlMs: -1000 }) })).token;
  assert.equal(verifyToken(c, req({ cookie: 'ironwall.csrf=' + expired, 'x-csrf-token': expired })).id, 'csrf.token-invalid');
  assert.equal(verifyToken(c, req({ cookie: 'ironwall.csrf=', 'x-csrf-token': '' })).id, 'csrf.token-missing');

  // The signature covers the credential the token was minted for, so a party that can write a
  // cookie on a sibling subdomain gains nothing by putting its own token in the victim's jar.
  const mine = issueToken(c, req({ cookie: 'sessionid=mine-session-value' })).token;
  assert.equal(verifyToken(c, req({ cookie: 'sessionid=mine-session-value; ironwall.csrf=' + mine, 'x-csrf-token': mine })), null);
  assert.equal(verifyToken(c, req({ cookie: 'sessionid=victim-session-value; ironwall.csrf=' + mine, 'x-csrf-token': mine })).id, 'csrf.token-invalid', 'minted for one session, useless for another');
  const anon = issueToken(c).token;
  assert.equal(verifyToken(c, req({ cookie: 'ironwall.csrf=' + anon, 'x-csrf-token': anon })), null, 'a first visit carries no credential and still gets a usable token');
  assert.equal(verifyToken(c, req({ cookie: 'sessionid=mine-session-value; ironwall.csrf=' + anon, 'x-csrf-token': anon })).id, 'csrf.token-invalid', 'and it stops working once the user signs in');
});

test('token mode asks for the token, and takes it instead of browser metadata', () => {
  const c = policy({ mode: 'token', token: tokenSection() });
  const ctx = ctxFor();
  const { token } = issueToken(c);
  const jar = 'ironwall.csrf=' + token;
  // A client with no browser headers at all passes on the strength of the token.
  assert.equal(checkCsrf(req({ cookie: jar, 'x-csrf-token': token }), ctx, c), null);
  assert.equal(checkCsrf(req({ cookie: jar, 'x-csrf-token': token, 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' }), ctx, c), null, 'the token is the proof');
  assert.equal(checkCsrf(req({ cookie: jar, 'sec-fetch-site': 'same-origin' }), ctx, c).id, 'csrf.token-missing', 'same-origin is not enough in token mode');
  assert.equal(checkCsrf(req({}), ctx, c).id, 'csrf.token-missing');
  assert.equal(checkCsrf(req({ cookie: jar, 'x-csrf-token': 'nope.1.2' }), ctx, c).id, 'csrf.token-invalid');
  assert.equal(checkCsrf(req({ cookie: jar, 'x-csrf-token': token }, 'GET'), ctx, c), null, 'safe methods are not state-changing');
  assert.equal(checkCsrf(req({}), Object.assign(ctxFor(), { pathDecoded: '/webhooks/pay' }), policy({ mode: 'token', token: tokenSection(), exclude: (p) => p.startsWith('/webhooks') }), c), null);
  // Configured alongside another mode, a valid token is accepted and a missing one changes nothing.
  const auto = policy({ token: tokenSection() });
  assert.equal(checkCsrf(req({ cookie: jar, 'x-csrf-token': token, 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' }), ctx, auto), null);
  assert.equal(checkCsrf(req({ cookie: 's=1', 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' }), ctx, auto).id, 'csrf.cross-site');
  // The body field is read when the request body is already parsed.
  assert.equal(checkCsrf(req({ cookie: jar }), Object.assign(ctxFor(), { body: { _csrf: token } }), c), null);
  assert.equal(checkCsrf(req({ cookie: jar }), Object.assign(ctxFor(), { body: { _csrf: 'wrong' } }), c).id, 'csrf.token-invalid');
});

test('trusted origins, exclusions and strict mode', async () => {
  let app = await start(Object.assign({ csrf: { trustedOrigins: ['https://admin.example.com', '*.partner.example'], exclude: ['/webhooks'], sameSite: 'deny' } }, QUIET));
  try {
    const cookie = { cookie: 'sessionid=abc', 'sec-fetch-site': 'cross-site' };
    assert.equal(await post(app, Object.assign({ origin: 'https://admin.example.com' }, cookie)), 200);
    assert.equal(await post(app, Object.assign({ origin: 'https://shop.partner.example' }, cookie)), 200);
    assert.equal(await post(app, Object.assign({ origin: 'https://partner.example.evil.example' }, cookie)), 403);
    assert.equal(await post(app, Object.assign({ origin: 'https://evil.example' }, cookie), 'POST', '/webhooks/payment'), 200);
    assert.equal(await post(app, { cookie: 'sessionid=abc', 'sec-fetch-site': 'same-site', origin: 'https://other.example.com' }), 403, 'sibling sub-domains are not trusted when sameSite is "deny"');
  } finally { await app.stop(); }
  app = await start(Object.assign({ csrf: { mode: 'strict' } }, QUIET));
  try {
    assert.equal(await post(app, { 'sec-fetch-site': 'cross-site', origin: 'https://partner.example' }), 403, 'strict mode does not look for cookies first');
    assert.equal(await post(app, {}), 200);
  } finally { await app.stop(); }
  app = await start(Object.assign({ routes: [{ path: '/public-api', csrf: false }] }, QUIET));
  try {
    const cookie = { cookie: 'sessionid=abc', 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' };
    assert.equal(await post(app, cookie, 'POST', '/public-api/vote'), 200);
    assert.equal(await post(app, cookie, 'POST', '/account'), 403);
  } finally { await app.stop(); }
});
