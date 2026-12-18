'use strict';

// One HTTP request that carries many operations is many requests as far as the application is
// concerned, and one as far as every rate limit is concerned. What must not happen is the
// opposite mistake: an ordinary body with a list in it being counted as a batch, which would
// throttle an application for doing what it is for.

const test = require('node:test');
const assert = require('node:assert/strict');
const { detect } = require('../lib/api/batch');
const { start } = require('./helpers/app');
const { request } = require('./helpers/http');

const QUIET = { rateLimit: false, probeLimit: false, authLimit: false, log: false };

test('a body with a list of records is not a batch', () => {
  assert.equal(detect({ customer: { name: 'Ada' }, items: [{ sku: 'a', qty: 1 }, { sku: 'b', qty: 2 }] }), null);
  assert.equal(detect({ events: [{ type: 'click' }, { type: 'view' }] }), null);
  assert.equal(detect([{ id: 1, name: 'a' }, { id: 2, name: 'b' }]), null, 'an array of records is data, not operations');
  assert.equal(detect({ requests: [{ note: 'a' }, { note: 'b' }] }), null, 'the envelope name alone proves nothing');
  assert.equal(detect('text'), null);
  assert.equal(detect([]), null);
});

test('a batch of operations is recognised and counted', () => {
  assert.deepEqual(detect([{ jsonrpc: '2.0', method: 'a' }, { jsonrpc: '2.0', method: 'b' }]).items, 2);
  assert.equal(detect([{ jsonrpc: '2.0', method: 'a' }]).kind, 'json-rpc');
  assert.equal(detect([{ query: '{ me { id } }' }, { query: '{ you { id } }' }]).kind, 'graphql');
  assert.equal(detect({ operations: [{ method: 'GET', url: '/a' }, { method: 'GET', url: '/b' }] }).items, 2);
  assert.equal(detect({ batch: [{ op: 'add', path: '/a', value: 1 }, { op: 'remove', path: '/b' }] }).kind, 'batch');
});

test('an application that posts line items all day is never throttled for it', async () => {
  const app = await start(QUIET, (req, res) => { req.resume(); req.on('end', () => { res.setHeader('content-type', 'application/json'); res.end('{"ok":true}'); }); });
  try {
    const order = { customer: { name: 'Ada Lovelace' }, items: Array.from({ length: 8 }, (_, i) => ({ sku: 'SKU-' + i, qty: 1 })) };
    // Well past the per-minute item budget if the line items were counted as operations.
    for (let i = 0; i < 200; i++) {
      const r = await request(app.port, { path: '/api/orders', body: JSON.stringify(order), headers: { 'content-type': 'application/json' } });
      assert.equal(r.status, 200, 'request ' + i);
    }
  } finally { await app.stop(); }
});

test('a real batch is held to the item budget', async () => {
  const app = await start(Object.assign({ api: { batch: { maxItems: 100, itemsPerMinute: 120 } } }, QUIET),
    (req, res) => { req.resume(); req.on('end', () => { res.setHeader('content-type', 'application/json'); res.end('[]'); }); });
  try {
    const batch = (n) => JSON.stringify(Array.from({ length: n }, (_, i) => ({ jsonrpc: '2.0', method: 'get', params: { id: i } })));
    const statuses = [];
    for (let i = 0; i < 4; i++) {
      statuses.push((await request(app.port, { path: '/rpc', body: batch(40), headers: { 'content-type': 'application/json' } })).status);
    }
    assert.deepEqual(statuses, [200, 200, 200, 429], '120 operations a minute is 3 batches of 40');

    const big = await request(app.port, { path: '/rpc', body: batch(400), headers: { 'content-type': 'application/json' } });
    assert.ok(big.status === 400 || big.status === 429, 'a batch past the per-request limit is refused: ' + big.status);
  } finally { await app.stop(); }
});
