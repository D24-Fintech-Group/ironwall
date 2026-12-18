'use strict';

const test = require('node:test');
const assert = require('node:assert');
const zlib = require('node:zlib');

const list = require('../lib/core/list');
const mod = require('../lib/modules/web');
if (!list.includes(mod)) list.push(mod);

const { start } = require('./helpers/app');
const { budget } = require('./helpers/timing');
const { request, raw } = require('./helpers/http');

const QUIET = { log: false };

test('a header that may appear once is refused when it arrives twice', async () => {
  const app = await start({}, (req, res) => res.end('ok'));
  try {
    const twice = await raw(app.port, 'GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: real/1.0\r\nUser-Agent: smuggled/1.0\r\nConnection: close\r\n\r\n', 400);
    assert.match(twice, /^HTTP\/1\.1 400/, 'two User-Agent headers are two requests in one');
    assert.ok(app.reasons().includes('web.duplicate-header'), 'the reason names the rule');

    const once = await raw(app.port, 'GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: real/1.0\r\nReferer: https://127.0.0.1/start\r\nConnection: close\r\n\r\n', 400);
    assert.match(once, /^HTTP\/1\.1 200/, 'an ordinary request with both headers once is served');
  } finally { await app.stop(); }
});

test('a header block larger than any client sends is refused', async () => {
  const app = await start(Object.assign({ web: { maxHeaderBytes: 8192 } }, QUIET), (req, res) => res.end('ok'));
  try {
    const padding = 'x'.repeat(2000);
    const big = await request(app.port, { path: '/a', headers: { 'x-a': padding, 'x-b': padding, 'x-c': padding, 'x-d': padding, 'x-e': padding } });
    assert.equal(big.status, 431);

    const normal = await request(app.port, { path: '/a', headers: { cookie: 'session=' + 'a'.repeat(1200), accept: 'text/html' } });
    assert.equal(normal.status, 200, 'a long but ordinary cookie is fine');
  } finally { await app.stop(); }
});

test('framing that does not belong to the protocol version is refused', async () => {
  const app = await start({}, (req, res) => res.end('ok'));
  try {
    const te10 = await raw(app.port, 'POST /a HTTP/1.0\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n', 400);
    assert.match(te10, /^HTTP\/1\.[01] 400/, 'HTTP/1.0 has no chunked encoding');

    const teHeader = await raw(app.port, 'GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\nTE: chunked\r\nConnection: close\r\n\r\n', 400);
    assert.match(teHeader, /^HTTP\/1\.1 400/, 'TE names response codings, never chunked');
    assert.ok(app.reasons().includes('web.framing-mismatch'));

    const ok = await raw(app.port, 'GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\nTE: trailers\r\nConnection: close\r\n\r\n', 400);
    assert.match(ok, /^HTTP\/1\.1 200/, 'TE: trailers is what a real client sends');
    const ok10 = await raw(app.port, 'GET /a HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n', 400);
    assert.match(ok10, /^HTTP\/1\.[01] 200/, 'plain HTTP/1.0 still works');
  } finally { await app.stop(); }
});

test('a compressed body may not inflate further than its ratio allows', async () => {
  // Not QUIET: this test reads the reason out of the events the helper collects.
  const app = await start({ limits: { body: '4mb' }, web: { maxCompressionRatio: 20, minInflatedBytes: 4096 } }, (req, res) => res.end('ok'));
  try {
    const bomb = zlib.gzipSync(Buffer.from('{"a":"' + 'A'.repeat(1000000) + '"}'));
    const r = await request(app.port, { path: '/a', body: bomb, headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' } });
    assert.equal(r.status, 413, 'a few kilobytes that become a megabyte stay under the absolute limit but not under the ratio');
    assert.ok(app.reasons().includes('body.decompression-bomb'));

    const real = zlib.gzipSync(Buffer.from(JSON.stringify({ note: 'a real compressed request body', items: [1, 2, 3] })));
    const ok = await request(app.port, { path: '/a', body: real, headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' } });
    assert.equal(ok.status, 200, 'an ordinary compressed body is served');
  } finally { await app.stop(); }
});

test('the envelope checks stay inside the hot path budget', async () => {
  const ironwall = require('..');
  const wall = ironwall(QUIET);
  try {
    const instance = wall.guard.modules.instances.get('web');
    const headers = {
      host: 'example.com', 'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
      accept: 'text/html,application/xhtml+xml', 'accept-language': 'en-GB,en;q=0.9',
      'accept-encoding': 'gzip, deflate, br', cookie: 'sid=' + 'a'.repeat(200), referer: 'https://example.com/'
    };
    const rawHeaders = [];
    for (const k of Object.keys(headers)) rawHeaders.push(k, headers[k]);
    const ctx = {
      req: { method: 'GET', url: '/orders/42', headers, rawHeaders, httpVersionMajor: 1, httpVersionMinor: 1 },
      bodyLimit: 1048576
    };
    for (let i = 0; i < 2000; i++) instance.head(ctx);
    const started = process.hrtime.bigint();
    const runs = 20000;
    for (let i = 0; i < runs; i++) instance.head(ctx);
    const micros = Number(process.hrtime.bigint() - started) / 1000 / runs;
    assert.equal(instance.head(ctx), null, 'an ordinary request has nothing to say');
    assert.ok(micros < budget(20), 'head costs ' + micros.toFixed(2) + ' microseconds, budget is 20 on the reference machine');
  } finally { wall.close(); }
});
