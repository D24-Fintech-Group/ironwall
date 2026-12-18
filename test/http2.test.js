'use strict';

// HTTP/2 (cleartext, for the test) through the same pipeline, and the reset-flood budget.

const test = require('node:test');
const assert = require('node:assert/strict');
const http2 = require('node:http2');
const ironwall = require('..');
const { wait } = require('./helpers/app');

function startH2(options, handler) {
  const events = [];
  const wall = ironwall(Object.assign({ log: (e) => events.push(e), rateLimit: false, probeLimit: false }, options));
  const server = http2.createServer(handler || ((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ path: req.url, body: Buffer.concat(chunks).toString('utf8'), version: req.httpVersion })); });
  }));
  wall.attach(server);
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    wall, server, events, port: server.address().port,
    stop() { return new Promise((r) => { wall.close(); server.close(() => r()); }); }
  })));
}

function h2request(session, headers, body) {
  return new Promise((resolve, reject) => {
    const req = session.request(headers, { endStream: body === undefined });
    let status = 0;
    const chunks = [];
    const out = {};
    req.on('response', (h) => { status = h[':status']; Object.assign(out, h); });
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve({ status, headers: out, body: Buffer.concat(chunks).toString('utf8') }));
    req.on('error', reject);
    if (body !== undefined) req.end(body);
  });
}

test('HTTP/2 requests are inspected like HTTP/1.1 requests', async () => {
  const s = await startH2({});
  const session = http2.connect('http://127.0.0.1:' + s.port);
  session.on('error', () => {});
  try {
    let r = await h2request(session, { ':path': '/hello?x=1', 'user-agent': 't' });
    assert.equal(r.status, 200);
    assert.equal(JSON.parse(r.body).version, '2.0');
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
    r = await h2request(session, { ':path': '/?q=' + encodeURIComponent("1' UNION SELECT password FROM users--"), 'user-agent': 't' });
    assert.equal(r.status, 403);
    r = await h2request(session, { ':method': 'POST', ':path': '/api', 'content-type': 'application/json', 'user-agent': 't' }, JSON.stringify({ a: 'fine', n: [1, 2] }));
    assert.equal(r.status, 200);
    assert.equal(JSON.parse(r.body).body, '{"a":"fine","n":[1,2]}', 'the held body is replayed to the application');
    r = await h2request(session, { ':method': 'POST', ':path': '/api', 'content-type': 'application/json', 'user-agent': 't' }, JSON.stringify({ a: '<script>alert(1)</script>' }));
    assert.equal(r.status, 403);
    r = await h2request(session, { ':method': 'POST', ':path': '/api', 'content-type': 'application/json', 'user-agent': 't' }, JSON.stringify({ a: 'x'.repeat(1200000) }));
    assert.equal(r.status, 413);
    r = await h2request(session, { ':path': '/.git/config', 'user-agent': 't' });
    assert.equal(r.status, 403);
    r = await h2request(session, { ':path': '/still-fine', 'user-agent': 't' });
    assert.equal(r.status, 200, 'the session survives refused streams');
    assert.equal(s.wall.stats().faults, 0);
  } finally { session.close(); await s.stop(); }
});

test('a session that keeps making the server reset streams is closed', async () => {
  const s = await startH2({ server: { http2ResetBudget: 20, http2ResetWindow: '10s' } }, (req, res) => { setTimeout(() => { if (!res.destroyed) res.end('late'); }, 200); });
  const session = http2.connect('http://127.0.0.1:' + s.port);
  let closed = false;
  session.on('error', () => {});
  session.on('close', () => { closed = true; });
  try {
    for (let i = 0; i < 60 && !closed; i++) {
      const req = session.request({ ':path': '/x' + i, 'user-agent': 't' });
      req.on('error', () => {});
      // let the request go out, then reset it: the pattern of a rapid-reset flood
      await wait(5);
      req.close(http2.constants.NGHTTP2_CANCEL);
    }
    await wait(300);
    assert.equal(closed, true, 'the server ended the session');
    assert.ok(s.events.some((e) => e.reason === 'http2.reset-flood'));
  } finally { if (!session.destroyed) session.destroy(); await s.stop(); }
});
