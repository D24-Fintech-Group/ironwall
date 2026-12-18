'use strict';

// The learning store by itself (lib/core/learn.js): what it counts, how much a client's
// observations weigh, that it stays bounded, and that its file can be lost, damaged or
// unwritable without anything else noticing.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { LearnStore, STORE_FILE, KEY_FILE, seal, unseal, routeMatcher, isProse } = require('../lib/core/learn');

const MINUTE = 60000;
const DAY = 86400000;

// Temporary directories go once every store of this file has been closed: a store that still has
// something to write would put its directory back.
const dirs = [];
function tmpdir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ironwall-learn-'));
  dirs.push(dir);
  return dir;
}

/** A store with a clock the test moves. */
const stores = [];
function make(options) {
  const clock = { t: 1700000000000 };
  const warnings = [];
  const store = new LearnStore(Object.assign({ now: () => clock.t, warn: (key, message) => warnings.push(message) }, options));
  stores.push(store);
  return { store, clock, warnings };
}

/** One finished request from a client, the way the module reports it. */
function hit(store, clock, client, key, extra) {
  const c = store.client(client, clock.t);
  const s = Object.assign({ key, status: 200, cred: false, ident: false, write: false, tier: 'sensitive', tierSet: false, pub: undefined, auth: false, llm: false, graphql: false }, extra);
  s.weight = store.weigh(c, s.ident, clock.t);
  return store.request(s, clock.t);
}

test.after(() => {
  for (const store of stores) store.close();
  for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true });
});

test('observe counts distinct values per route and facet, and seen/count/distinct/facet read them back', () => {
  const { store } = make();
  store.observe('POST /orders', 'type', 'application/json');
  store.observe('POST /orders', 'type', 'application/json');
  store.observe('POST /orders', 'type', 'text/csv');
  store.observe('GET /orders', 'type', 'text/html');
  assert.deepEqual(store.seen('POST /orders', 'type').map((v) => [v.value, v.count]), [['application/json', 2], ['text/csv', 1]]);
  assert.equal(store.count('POST /orders', 'type', 'application/json'), 2);
  assert.equal(store.count('POST /orders', 'type', 'image/png'), 0);
  assert.equal(store.distinct('POST /orders', 'type'), 2);
  assert.deepEqual(store.facet('type').map((f) => f.route).sort(), ['GET /orders', 'POST /orders']);
  assert.deepEqual(store.seen('GET /nowhere', 'type'), []);
  assert.equal(store.routeList().length, 0, 'a facet alone does not make a route anybody was answered on');
});

test('every table is bounded: values per facet, facets, fields and routes', () => {
  const { store, clock } = make({ maxRoutes: 20, maxValues: 8, maxFacets: 4, maxFields: 5 });
  for (let i = 0; i < 100; i++) store.observe('GET /a', 'ua', 'value-' + i);
  assert.equal(store.distinct('GET /a', 'ua'), 8);
  for (let i = 0; i < 20; i++) store.observe('GET /a', 'facet-' + i, 'x');
  assert.equal(store.routes.get('GET /a').facets.size, 4);
  assert.equal(store.observe('GET /a', 'ua', 'x'.repeat(500)), false, 'an over-long value is not recorded');
  const r = hit(store, clock, 'c1', 'POST /form');
  const wide = {};
  for (let i = 0; i < 50; i++) wide['f' + i] = i;
  store.shape(r, 'body', wide, 1);
  assert.equal(r.fields.size, 5);
  for (let i = 0; i < 200; i++) hit(store, clock, 'c1', 'GET /page/' + i + 'x');
  assert.ok(store.routes.size <= 20, 'routes: ' + store.routes.size);
  assert.equal(hit(store, clock, 'c1', 'GET /' + 'a'.repeat(400)), null, 'an over-long route name is not recorded');
});

test('a full facet keeps what trusted clients send: low-weight junk cannot push it out', () => {
  const { store } = make({ maxValues: 4 });
  for (const v of ['a', 'b', 'c', 'd']) store.observe('GET /x', 'k', v, 1);
  for (let i = 0; i < 50; i++) store.observe('GET /x', 'k', 'junk-' + i, 0.1);
  assert.deepEqual(store.seen('GET /x', 'k').map((v) => v.value).sort(), ['a', 'b', 'c', 'd']);
  // and the other way round: junk that got there first makes room for a value that counts more
  for (const v of ['j1', 'j2', 'j3', 'j4']) store.observe('GET /y', 'k', v, 0.1);
  assert.equal(store.observe('GET /y', 'k', 'real', 1), true);
  assert.equal(store.count('GET /y', 'k', 'real'), 1);
});

test('poisoning: a new anonymous client and a client with a finding count a tenth; a signed-in or settled client counts fully', () => {
  const { store, clock } = make();
  const fresh = store.client('fresh', clock.t);
  assert.equal(store.trust(fresh, false, clock.t), 0.1, 'anonymous and first seen just now');
  assert.equal(store.trust(fresh, true, clock.t), 1, 'the application says who it is');
  clock.t += 9 * MINUTE;
  assert.equal(store.trust(fresh, false, clock.t), 0.1);
  clock.t += 2 * MINUTE;
  assert.equal(store.trust(fresh, false, clock.t), 1, 'ten minutes without a finding');
  store.finding(fresh, 'shape.unknown-field', false);
  assert.equal(store.trust(fresh, false, clock.t), 1, 'a rule that needs knowledge of the application says nothing against a client');
  store.finding(fresh, 'sqli.union', true);
  assert.equal(store.trust(fresh, false, clock.t), 0.1, 'a finding against it');
  assert.equal(store.trust(fresh, true, clock.t), 0.1, 'signing in does not undo a finding');
});

test('poisoning: a slow drip from new clients does not move a baseline that real clients set', () => {
  const { store, clock } = make();
  const note = 'Please leave the parcel with the neighbour at number twelve if nobody is in.';
  // a settled, signed-in population teaches that "note" is free text and "sku" is not
  for (let i = 0; i < 30; i++) {
    const r = hit(store, clock, 'user-' + (i % 5), 'POST /orders', { ident: true, cred: true, write: true });
    store.shape(r, 'body', { sku: 'A-1' + i, note }, 1);
  }
  assert.equal(store.fieldKind('POST /orders', 'body', 'note'), 'prose');
  assert.equal(store.fieldKind('POST /orders', 'body', 'sku'), 'string');
  const before = store.routes.get('POST /orders').w;
  // 150 different new anonymous clients, one request each, all trying to teach that "sku" takes long text
  for (let i = 0; i < 150; i++) {
    clock.t += 1000;
    const c = store.client('drip-' + i, clock.t);
    const w = store.weigh(c, false, clock.t);
    assert.equal(w, 0.1);
    const r = store.request({ key: 'POST /orders', weight: w, status: 200, cred: false, ident: false, write: true, tier: 'sensitive', tierSet: false, pub: undefined }, clock.t);
    store.shape(r, 'body', { sku: 'union select password from users where the name is like this one', note }, w);
  }
  assert.equal(store.fieldKind('POST /orders', 'body', 'sku'), 'string', '150 poisoned requests weigh 15: not enough to turn a field into prose');
  assert.equal(Math.round(store.routes.get('POST /orders').w - before), 15, 'and they add 15, not 150, to the request count promotion uses');
  assert.equal(store.fieldKind('POST /orders', 'body', 'nope'), '');
  assert.equal(store.fieldKind('GET /nowhere', 'query', 'q'), '');
});

test('poisoning: one client cannot be the whole baseline (hourly cap per client)', () => {
  const { store, clock } = make({ actorCap: 50 });
  const c = store.client('busy', clock.t);
  clock.t += 11 * MINUTE;
  let full = 0;
  for (let i = 0; i < 200; i++) if (store.weigh(c, false, clock.t) === 1) full++;
  assert.equal(full, 50);
  clock.t += 3600000;
  assert.equal(store.weigh(c, false, clock.t), 1, 'the share is per hour');
});

test('shape records names and JSON types, never a value', () => {
  const { store, clock } = make();
  const r = hit(store, clock, 'c', 'POST /profile', { ident: true });
  store.shape(r, 'body', { name: 'Ada Lovelace', age: 36, tags: ['a'], address: { city: 'London' }, active: true, nickname: null, secretToken: 'sk_live_do_not_keep_me' }, 1);
  const kinds = {};
  for (const [name, f] of r.fields) kinds[name] = f.kind;
  assert.deepEqual(kinds, { name: 'string', age: 'number', tags: 'array', address: 'object', active: 'boolean', nickname: 'null', secretToken: 'string' });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ironwall-learn-'));
  try {
    const persisted = new LearnStore({ dir, now: () => clock.t });
    const pr = hit(persisted, clock, 'c', 'POST /profile', { ident: true });
    persisted.shape(pr, 'body', { name: 'Ada Lovelace', secretToken: 'sk_live_do_not_keep_me' }, 1);
    persisted.flush();
    const written = fs.readFileSync(path.join(dir, STORE_FILE), 'utf8');
    assert.ok(written.includes('secretToken'), 'the field name is recorded');
    assert.ok(!written.includes('sk_live_do_not_keep_me') && !written.includes('Ada Lovelace'), 'no value reaches the file');
    persisted.close();
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  assert.equal(isProse('short text'), false);
  assert.equal(isProse('a'.repeat(100)), false, 'long but not a sentence');
});

test('persistence: what was learned comes back, the write is atomic and the file is versioned JSON', (t) => {
  const dir = tmpdir();
  const a = make({ dir });
  assert.equal(a.store.persist, true);
  for (let i = 0; i < 12; i++) hit(a.store, a.clock, 'c' + i, 'GET /health');
  a.store.observe('GET /health', 'type', 'text/plain');
  a.store.set('key', 'x-api-key', { count: 3, min: 24, max: 40 });
  assert.equal(a.store.flush(), true);
  const file = path.join(dir, STORE_FILE);
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(parsed.ironwall, 'learn');
  assert.equal(parsed.schema, 1);
  assert.deepEqual(fs.readdirSync(dir).sort(), [KEY_FILE, STORE_FILE].sort(), 'the store and the key it signs with, no temporary file left behind');
  a.store.close();

  const b = make({ dir });
  assert.equal(b.store.loaded, true);
  assert.equal(b.store.routes.get('GET /health').hits, 12);
  assert.equal(b.store.count('GET /health', 'type', 'text/plain'), 1);
  assert.deepEqual(b.store.get('key', 'x-api-key'), { count: 3, min: 24, max: 40 });
  assert.equal(b.store.clients.size, 0, 'clients (addresses) are not written down');
  assert.deepEqual(b.warnings, []);
  b.store.close();
});

test('persistence: at most one write every 30 seconds, and never from an observation', async (t) => {
  const dir = tmpdir();
  const { store, clock } = make({ dir });
  hit(store, clock, 'c', 'GET /a');
  assert.equal(fs.existsSync(path.join(dir, STORE_FILE)), false, 'observing writes nothing');
  clock.t += 30000;
  store.sweep(clock.t);
  await new Promise((resolve) => setImmediate(resolve));
  while (store.writing) await new Promise((resolve) => setImmediate(resolve));
  assert.equal(store.writes, 1);
  hit(store, clock, 'c', 'GET /a');
  clock.t += 10000;
  store.sweep(clock.t);
  while (store.writing) await new Promise((resolve) => setImmediate(resolve));
  assert.equal(store.writes, 1, 'ten seconds later: too early');
  clock.t += 20000;
  store.sweep(clock.t);
  while (store.writing) await new Promise((resolve) => setImmediate(resolve));
  assert.equal(store.writes, 2);
  store.sweep(clock.t + 60000);
  while (store.writing) await new Promise((resolve) => setImmediate(resolve));
  assert.equal(store.writes, 2, 'nothing changed, nothing written');
  store.close();
});

test('persistence: a damaged, foreign, unsigned or newer file is ignored with a warning, never a crash', (t) => {
  // The hostile one is signed, because an unsigned file never gets as far as being read: it is
  // what a store written by this deployment would look like if its content had been tampered with.
  const secret = Buffer.from('a-deployment-secret-of-at-least-32-chars');
  const hostile = JSON.stringify({ routes: 'x', rules: [[1, 2], ['a.b', { move: { state: 'off' } }]], known: [{}], totals: 7, kv: [[1]], history: [null], marks: 5 });
  const cases = [
    ['damaged', '{"ironwall":"learn","schema":1,"mac":"00', /not valid JSON/, null],
    ['foreign', JSON.stringify({ name: 'some-other-tool', version: '1.0.0' }), /not written by ironwall/, null],
    ['newer', JSON.stringify({ ironwall: 'learn', schema: 99, mac: '', data: {} }), /schema version is 99/, null],
    ['unsigned', seal('learn', '{"routes":[]}', null), /signature does not match/, null],
    ['hostile', seal('learn', hostile, secret), null, secret]
  ];
  for (const [name, content, expected, key] of cases) {
    const dir = tmpdir();
    fs.writeFileSync(path.join(dir, STORE_FILE), content);
    const { store, warnings } = make(key === null ? { dir } : { dir, secret: key });
    if (expected !== null) {
      assert.equal(store.loaded, false, name);
      assert.equal(warnings.length, 1, name);
      assert.match(warnings[0], expected, name);
    } else {
      assert.equal(store.loaded, true, name);
      assert.equal(store.rules.get('a.b').move, null, 'a file can never switch a rule off');
    }
    assert.equal(store.routes.size, 0, name);
    assert.equal(store.persist, true, name + ': the store goes on and overwrites the file');
    store.close();
  }
});

test('persistence: a directory that cannot be written switches persistence off with one warning', (t) => {
  const dir = tmpdir();
  const blocker = path.join(dir, 'a-file');
  fs.writeFileSync(blocker, 'x');
  const { store, clock, warnings } = make({ dir: path.join(blocker, 'sub') });
  assert.equal(store.persist, false);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /cannot write .*lost at restart/);
  hit(store, clock, 'c', 'GET /a');
  assert.equal(store.flush(), false);
  store.sweep(clock.t + 60000);
  assert.equal(store.routes.get('GET /a').hits, 1, 'learning goes on in memory');
  assert.equal(warnings.length, 1, 'said once');
});

test('persistence: with a deployment secret the file is signed, and a changed or unsigned file is refused', (t) => {
  const dir = tmpdir();
  const secret = Buffer.from('a-deployment-secret-of-at-least-32-chars');
  const a = make({ dir, secret });
  hit(a.store, a.clock, 'c', 'GET /a');
  a.store.flush();
  a.store.close();
  const file = path.join(dir, STORE_FILE);
  const good = fs.readFileSync(file, 'utf8');
  assert.equal(make({ dir, secret }).store.loaded, true);

  fs.writeFileSync(file, good.replace('"GET /a"', '"GET /b"'));
  const tampered = make({ dir, secret });
  assert.equal(tampered.store.loaded, false);
  assert.match(tampered.warnings[0], /signature does not match/);

  fs.writeFileSync(file, good);
  const other = make({ dir, secret: Buffer.from('another-deployment-secret-32-chars-long!') });
  assert.equal(other.store.loaded, false, 'a file from another deployment');

  assert.throws(() => unseal('learn', seal('learn', '{}', null), secret), /signature does not match/);
  assert.throws(() => unseal('learn', seal('learn', '{}', secret), null), /no key to verify it with/);
  assert.deepEqual(unseal('learn', seal('learn', '{"a":1}', secret), secret), { a: 1 });
  // the command line has to be given the secret too: a file it cannot verify is a file that
  // says which rules are enforced, written by whoever reached the directory last
  fs.writeFileSync(file, good);
  assert.equal(new LearnStore({ dir, readOnly: true }).loaded, false);
  assert.equal(new LearnStore({ dir, readOnly: true, secret }).loaded, true);
});

test('persistence: without a deployment secret the store signs with a key of its own, and refuses what is not signed with it', (t) => {
  const dir = tmpdir();
  const a = make({ dir });
  hit(a.store, a.clock, 'c', 'GET /a');
  a.store.flush();
  a.store.close();
  const keyFile = path.join(dir, KEY_FILE);
  assert.equal(fs.statSync(keyFile).mode & 0o777, 0o600, 'nobody else reads the key');
  assert.equal(fs.readFileSync(keyFile).length >= 32, true);
  assert.equal(make({ dir }).store.loaded, true, 'the key is kept, so the next run reads what was learned');
  // what the audited attack writes: a file in the directory that demotes a rule
  fs.writeFileSync(path.join(dir, STORE_FILE), seal('learn', '{"routes":[],"rules":[["a.b",{"move":{"state":"learn"}}]]}', null));
  const planted = make({ dir });
  assert.equal(planted.store.loaded, false);
  assert.match(planted.warnings[0], /signature does not match/);
});

test('routeMatcher matches exactly the learned route, with its identifier placeholders', () => {
  const exact = routeMatcher('/health');
  assert.equal(exact('/health', '/health'), true);
  assert.equal(exact('/health/deep', '/health/deep'), false, 'not a prefix');
  assert.equal(exact('/Health'), true, 'case-insensitive like every route name');
  const ids = routeMatcher('/users/:n/orders/:uuid');
  assert.equal(ids('/users/42/orders/8f14e45f-ceea-467f-a0e6-3f2c1d4b5a69'), true);
  assert.equal(ids('/users/abc/orders/8f14e45f-ceea-467f-a0e6-3f2c1d4b5a69'), false);
  assert.equal(ids('/users/42/orders/8f14e45f-ceea-467f-a0e6-3f2c1d4b5a69/x'), false);
  const folder = routeMatcher('/assets/*');
  assert.equal(folder('/assets/app.js'), true);
  assert.equal(folder('/assetsx/app.js'), false);
  const dotted = routeMatcher('/v1.0/items/:n');
  assert.equal(dotted('/v1.0/items/7'), true);
  assert.equal(dotted('/v1x0/items/7'), false, 'a dot in the route is a dot');
  // hostile input costs nothing: the expression is anchored and its repeats are bounded
  const started = process.hrtime.bigint();
  ids('/users/' + '1'.repeat(60000) + '/orders/x');
  assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 10);
});

test('the route inventory: busiest first, in the agreed shape, and a route settles after enough trusted traffic and time', () => {
  const { store, clock } = make({ routeRequests: 10, promoteAfter: 7 * DAY });
  assert.deepEqual(store.routeList(), []);
  for (let i = 0; i < 3; i++) hit(store, clock, 'u1', 'GET /a', { ident: true });
  for (let i = 0; i < 12; i++) hit(store, clock, 'u1', 'POST /b/:n', { ident: true, write: true, tier: 'critical' });
  const routes = store.routeList();
  assert.deepEqual(routes.map((r) => r.key), ['POST /b/:n', 'GET /a']);
  assert.deepEqual(Object.keys(routes[0]).sort(), ['firstSeen', 'hits', 'key', 'lastSeen', 'method', 'path', 'state', 'tier']);
  assert.deepEqual([routes[0].method, routes[0].path, routes[0].tier, routes[0].hits, routes[0].state], ['POST', '/b/:n', 'critical', 12, 'learning']);
  assert.equal(store.knowsRoute('POST /b/:n'), true);
  assert.equal(store.knowsRoute('GET /a'), false, 'three requests are not yet a known route');
  assert.equal(store.knowsRoute('GET /never'), false);
  clock.t += 8 * DAY;
  hit(store, clock, 'u1', 'POST /b/:n', { ident: true, write: true, tier: 'critical' });
  assert.equal(store.routeList()[0].state, 'enforcing');
});
