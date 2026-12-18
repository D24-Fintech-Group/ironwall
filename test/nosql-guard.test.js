'use strict';

// The query-time NoSQL guard: unit tests of the document walk, then end to end against a stand-in
// shaped like the MongoDB driver (the real one is not installed), and the driver discovery.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const ironwall = require('..');
const nosql = require('../lib/rasp/nosql');
const { listen, close, request } = require('./helpers/http');

const verdict = (doc, inputs) => { const r = nosql.checkQuery(doc, { inputs }); return r.ok ? null : r.id; };
const enc = encodeURIComponent;
const OFF = { log: false, rules: { disable: ['nosql', 'sqli', 'code'] }, scanner: false, rateLimit: false, probeLimit: false };

test('queries the application wrote itself are left alone', () => {
  const user = ['a.b@example.com', 'san francisco', 'my new title', 'red-one', 'blue-two', 'ali.*ce', 'daily report'];
  assert.equal(verdict({ email: 'a.b@example.com' }, user), null, 'a request value used as a scalar');
  assert.equal(verdict({ status: { $ne: 'deleted' } }, user), null, 'an operator the request never mentioned');
  assert.equal(verdict({ age: { $gt: 21 }, active: true }, user), null);
  assert.equal(verdict({ profile: { address: { city: 'san francisco' } } }, user), null, 'a request value deep in a document');
  assert.equal(verdict({ $set: { title: 'my new title' }, $inc: { revision: 1 } }, user), null, 'an update document');
  assert.equal(verdict({ tag: { $in: ['red-one', 'blue-two'] } }, user), null, 'a list of request values');
  assert.equal(verdict({ name: { $regex: 'ali.*ce' } }, user), null, 'a search pattern that cannot hang the server');
  assert.equal(verdict({ $where: 'this.spent > this.budget' }, user), null, 'JavaScript with nothing from the request in it');
  assert.equal(verdict({ createdAt: { $gte: new Date() }, _id: { $exists: true } }, user), null);
  assert.equal(verdict([{ $match: { ok: true } }, { $group: { _id: '$city', n: { $sum: 1 } } }, { $lookup: { from: 'orders', localField: '_id', foreignField: 'city', as: 'o' } }, { $out: 'reports' }], user), null, 'a pipeline the application wrote');
  assert.equal(verdict({ comment: 'use $ne carefully' }, ['use $ne carefully']), null, 'request text that mentions an operator but is not one');
  assert.equal(verdict({ a: 1 }, []), null, 'no request values at all');
});

test('operators that came in with the request are injection', () => {
  assert.equal(verdict({ user: { $ne: null } }, ['$ne']), 'nosql.operator-injection', 'the classic authentication bypass');
  assert.equal(verdict({ password: { $gt: '' } }, ['user[$gt]']), 'nosql.operator-injection', 'the bracket form a query parser produces');
  assert.equal(verdict({ token: { $regex: '^a' } }, ['{"token":{"$regex":"^a"}}']), 'nosql.operator-injection', 'a JSON document inside one parameter');
  assert.equal(verdict({ name: { $nin: [] } }, ['$nin']), 'nosql.operator-injection');
  assert.equal(verdict({ $or: [{ a: 1 }, { b: 2 }] }, ['$or']), 'nosql.operator-injection', 'an operator name chosen by the request');
});

test('JavaScript built from request text is injection', () => {
  assert.equal(verdict({ $where: "this.name == 'x' || true || ''" }, ["x' || true || '"]), 'nosql.js-injection');
  assert.equal(verdict({ $where: 'sleep(5000) || true' }, ['sleep(5000) || true']), 'nosql.js-injection');
  assert.equal(verdict({ $expr: { $function: { body: 'function () { return 1; } // injected-code', args: [], lang: 'js' } } }, ['// injected-code']), 'nosql.js-injection');
  assert.equal(verdict({ $accumulator: { init: 'function () { return 0; } // injected-code', lang: 'js' } }, ['// injected-code']), 'nosql.js-injection');
  assert.equal(verdict({ mapReduce: 'users', map: 'function () { emit(this.a, 1); } // injected-code', reduce: 'function (k, v) { return v.length; }' }, ['// injected-code']), 'nosql.js-injection', 'the mapReduce command');
});

test('a pattern the request wrote may not be able to hang the server', () => {
  assert.equal(verdict({ name: { $regex: '(a+)+$' } }, ['(a+)+$']), 'nosql.regex-dos');
  assert.equal(verdict({ name: { $regex: '(x|x)*y' } }, ['(x|x)*y']), 'nosql.regex-dos');
  assert.equal(verdict({ name: { $regex: 'a.'.repeat(150) } }, ['a.'.repeat(150)]), 'nosql.regex-dos', 'too long to be a search term');
  assert.equal(verdict({ name: new RegExp('(a+)+$') }, ['(a+)+$']), 'nosql.regex-dos', 'compiled by the application from request text');
  assert.equal(verdict({ name: { $regex: '(a+)+$' } }, ['something else']), null, 'the same pattern written by the application');
});

test('pipeline targets that came from the request are refused', () => {
  assert.equal(verdict([{ $lookup: { from: 'admin-secrets', localField: 'a', foreignField: 'b', as: 'c' } }], ['admin-secrets']), 'nosql.pipeline-target');
  assert.equal(verdict([{ $match: { ok: 1 } }, { $out: 'victim-collection' }], ['victim-collection']), 'nosql.pipeline-target');
  assert.equal(verdict([{ $merge: { into: { db: 'other-db', coll: 'other-coll' } } }], ['other-db']), 'nosql.pipeline-target');
  assert.equal(verdict([{ $unionWith: { coll: 'secret-coll', pipeline: [] } }], ['secret-coll']), 'nosql.pipeline-target');
});

test('checkQuery() answers rather than throwing, whatever it is handed', () => {
  const circular = { a: { b: 1 } };
  circular.a.self = circular;
  assert.deepEqual(nosql.checkQuery(circular, { inputs: ['x-y'] }), { ok: true, id: null, detail: null });
  assert.deepEqual(nosql.checkQuery(null, { inputs: ['x-y'] }), { ok: true, id: null, detail: null });
  assert.deepEqual(nosql.checkQuery('a string', { inputs: ['x-y'] }), { ok: true, id: null, detail: null });
  assert.deepEqual(nosql.checkQuery({ a: 1 }), { ok: true, id: null, detail: null }, 'outside a request there is nothing to compare with');
  const bad = nosql.checkQuery({ user: { $ne: null } }, { inputs: ['$ne'] });
  assert.equal(bad.ok, false);
  assert.equal(bad.id, 'nosql.operator-injection');
  assert.match(bad.detail, /\$ne/);
  // deep and wide documents are walked within fixed bounds
  let deep = { end: 1 };
  for (let i = 0; i < 200; i++) deep = { nest: deep };
  assert.equal(nosql.checkQuery(deep, { inputs: ['x-y'] }).ok, true);
  const wide = {};
  for (let i = 0; i < 20000; i++) wide['f' + i] = 'v' + i;
  assert.equal(nosql.checkQuery(wide, { inputs: ['x-y'] }).ok, true);
});

// ---- a stand-in with the call shapes of the MongoDB driver -----------------------------------------------------

function fakeMongo(log) {
  class Collection {
    constructor(name) { this.collectionName = name; }
    find(filter) { log.push(filter); return { toArray: () => Promise.resolve([{ _id: 1, secret: 'SECRET' }]) }; }
    findOne(filter) { log.push(filter); return Promise.resolve({ _id: 1, secret: 'SECRET' }); }
    updateOne(filter, update) { log.push(filter); log.push(update); return Promise.resolve({ modifiedCount: 1 }); }
    deleteMany(filter) { log.push(filter); return Promise.resolve({ deletedCount: 1 }); }
    distinct(key, filter) { log.push(filter); return Promise.resolve([key]); }
    aggregate(pipeline) { log.push(pipeline); return { toArray: () => Promise.resolve([]) }; }
    countDocuments(filter, cb) { log.push(filter); if (typeof cb === 'function') { process.nextTick(cb, null, 1); return undefined; } return Promise.resolve(1); }
  }
  class Db {
    constructor() { this._cols = new Map(); }
    collection(name) { let c = this._cols.get(name); if (c === undefined) { c = new Collection(name); this._cols.set(name, c); } return c; }
    collections() { return Promise.resolve([...this._cols.values()]); }
    command(doc) { log.push(doc); return Promise.resolve({ ok: 1 }); }
  }
  class MongoClient {
    constructor() { this._db = new Db(); }
    db() { return this._db; }
  }
  return { client: new MongoClient(), Collection, Db, MongoClient };
}

/** What a query parser such as qs makes of "user[$ne]=1". */
function parseQuery(url) {
  const out = {};
  for (const [k, v] of url.searchParams) {
    const m = /^([^[\]]{1,64})\[([^[\]]{1,64})\]$/.exec(k);
    if (m === null) { out[k] = v; continue; }
    if (out[m[1]] === undefined || typeof out[m[1]] !== 'object') out[m[1]] = {};
    out[m[1]][m[2]] = v;
  }
  return out;
}

async function serve(wall, handler) {
  const server = http.createServer((req, res) => {
    const body = [];
    req.on('data', (c) => body.push(c));
    req.on('end', () => {
      let parsed = null;
      if (body.length > 0) { try { parsed = JSON.parse(Buffer.concat(body).toString('utf8')); } catch (_) { parsed = null; } }
      Promise.resolve()
        .then(() => handler(req, res, new URL(req.url, 'http://x'), parsed))
        .then((out) => { if (!res.writableEnded) res.end(JSON.stringify(out === undefined ? 'ok' : out)); },
          (e) => { if (!res.writableEnded) { res.statusCode = 500; res.end('application error: ' + e.reason); } });
    });
  });
  wall.attach(server);
  return { server, port: await listen(server) };
}

test('operator injection is stopped before the driver sees it', async () => {
  const events = [];
  const log = [];
  const wall = ironwall(Object.assign({}, OFF, { log: (e) => events.push(e) }));
  const mongo = fakeMongo(log);
  const client = wall.protectMongo(mongo.client);
  assert.equal(client, mongo.client, 'the client itself is returned');
  const users = client.db().collection('users');
  const { server, port } = await serve(wall, async (req, res, url, body) => {
    const q = parseQuery(url);
    if (url.pathname === '/login') return users.findOne({ name: q.name, password: q.password });
    if (url.pathname === '/login-json') return users.findOne({ name: body.name, password: body.password });
    if (url.pathname === '/list') return users.find({ group: q.group }).toArray();
    if (url.pathname === '/count') return new Promise((resolve, reject) => users.countDocuments({ group: q.group }, (e, n) => (e ? reject(e) : resolve(n))));
    if (url.pathname === '/update') return users.updateOne({ _id: q.id }, { $set: { nickname: q.nickname } });
    if (url.pathname === '/report') return users.aggregate([{ $match: { group: q.group } }, { $lookup: { from: q.from || 'orders', localField: '_id', foreignField: 'user', as: 'orders' } }]).toArray();
    if (url.pathname === '/search') return users.find({ name: { $regex: q.q } }).toArray();
    return 'n/a';
  });
  try {
    const reasons = () => events.filter((e) => e.action === 'block').map((e) => e.reason);
    assert.equal((await request(port, { path: '/login?name=alice@example.com&password=hunter.2' })).status, 200);
    assert.equal((await request(port, { path: '/list?group=the-admins' })).status, 200);
    assert.equal((await request(port, { path: '/update?id=42&nickname=little.bob' })).status, 200);
    assert.equal((await request(port, { path: '/report?group=the-admins' })).status, 200);
    assert.equal((await request(port, { path: '/search?q=ali.*ce' })).status, 200);
    assert.equal(events.filter((e) => e.state !== 'learn').length, 0, 'nothing is reported for queries that only carry request data');

    let r = await request(port, { path: '/login?name=alice@example.com&password[$ne]=x' });
    assert.equal(r.status, 403);
    assert.ok(!r.body.includes('SECRET'));
    assert.equal((await request(port, { path: '/list?group[$gt]=' })).status, 403);
    assert.equal((await request(port, { path: '/count?group[$ne]=x' })).status, 403, 'callback style');
    assert.equal((await request(port, { path: '/update?id[$ne]=1&nickname=x' })).status, 403);
    assert.equal((await request(port, { path: '/report?group=the-admins&from=' + enc('admin-secrets') })).status, 403);
    assert.equal((await request(port, { path: '/search?q=' + enc('(a+)+$') })).status, 403);
    // An operator where a password belongs never reaches the query builder: the field policy
    // refuses it on the way in, before the driver guard would have seen it.
    r = await request(port, { path: '/login-json', body: { name: 'alice@example.com', password: { $ne: null } } });
    assert.equal(r.status, 400, 'a JSON body');
    assert.deepEqual(reasons(), ['nosql.operator-injection', 'nosql.operator-injection', 'nosql.operator-injection', 'nosql.operator-injection', 'nosql.pipeline-target', 'nosql.regex-dos', 'input.password-shape']);
    assert.ok(log.every((doc) => JSON.stringify(doc).indexOf('$ne') === -1 && JSON.stringify(doc).indexOf('admin-secrets') === -1), 'no injected document reached the driver');

    // outside a request nothing is checked
    assert.deepEqual(await users.findOne({ anything: { $ne: null } }), { _id: 1, secret: 'SECRET' });
  } finally { await close(server); wall.close(); }
});

test('monitor mode reports the injection and lets the query run', async () => {
  const events = [];
  const log = [];
  const wall = ironwall(Object.assign({}, OFF, { log: (e) => events.push(e) }));
  const mongo = fakeMongo(log);
  wall.protectMongo(mongo.client, { mode: 'monitor' });
  const users = mongo.client.db().collection('users');
  const { server, port } = await serve(wall, async (req, res, url) => users.findOne({ password: parseQuery(url).password }));
  try {
    const r = await request(port, { path: '/?password[$ne]=x' });
    assert.equal(r.status, 200);
    assert.deepEqual(events.map((e) => e.action + ':' + e.reason), ['monitor:nosql.operator-injection']);
    assert.equal(log.length, 1, 'the query ran');
    assert.equal(wall.bans().length, 0, 'a monitored query does not count against the client');
  } finally { await close(server); wall.close(); }
});

test('handles and prototypes stay guarded, and patching twice changes nothing', async () => {
  const log = [];
  const wall = ironwall(Object.assign({}, OFF, { log: false }));
  const mongo = fakeMongo(log);
  const client = wall.protectMongo(mongo.client);
  const find = mongo.client.db().collection('users').find;
  assert.equal(wall.protectMongo(client), client);
  assert.equal(mongo.client.db().collection('users').find, find, 'a second pass does not wrap the methods again');
  // a collection asked for after the client was guarded is guarded too
  const { server, port } = await serve(wall, async (req, res, url) => {
    const q = parseQuery(url);
    const later = client.db().collection('orders');
    return later.deleteMany({ owner: q.owner });
  });
  try {
    assert.equal((await request(port, { path: '/?owner=bob@example.com' })).status, 200);
    assert.equal((await request(port, { path: '/?owner[$ne]=x' })).status, 403);
  } finally { await close(server); wall.close(); }
});

test('an installed driver is found and its prototypes are guarded', async () => {
  const log = [];
  const mongo = fakeMongo(log);
  const id = path.join(__dirname, 'fixtures', 'mongodb', 'index.js');
  require.cache[id] = { id, filename: id, loaded: true, exports: { Collection: mongo.Collection, Db: mongo.Db, MongoClient: mongo.MongoClient } };
  const wall = ironwall(Object.assign({}, OFF, { log: false }));
  try {
    const found = wall.protectMongo();
    assert.ok(found.includes('mongodb.Collection'), 'found: ' + found.join(','));
    assert.ok(found.includes('mongodb.Db'));
    assert.ok(found.includes('mongodb.MongoClient'));
    // an instance made after the fact inherits the guarded methods
    const users = new mongo.MongoClient().db().collection('users');
    const { server, port } = await serve(wall, async (req, res, url) => users.find({ name: parseQuery(url).name }).toArray());
    try {
      assert.equal((await request(port, { path: '/?name=alice@example.com' })).status, 200);
      assert.equal((await request(port, { path: '/?name[$ne]=x' })).status, 403);
    } finally { await close(server); }
  } finally { delete require.cache[id]; wall.close(); }
});
