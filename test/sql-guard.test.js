'use strict';

// The query-time SQL guard: unit tests of the analysis, then end to end against a real SQLite database
// and against stand-ins that reproduce the call shapes of the common PostgreSQL and MySQL drivers.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { spawn } = require('node:child_process');
const path = require('node:path');
const ironwall = require('..');
const { budget } = require('./helpers/timing');
const sql = require('../lib/rasp/sql');
const { inputsOf } = require('../lib/rasp/inputs');
const { listen, close, request } = require('./helpers/http');

let DatabaseSync = null;
try { DatabaseSync = require('node:sqlite').DatabaseSync; } catch (_) { DatabaseSync = null; }
const needsSqlite = { skip: DatabaseSync === null ? 'node:sqlite is not available in this Node.js version' : false };

const idx = (values) => inputsOf({ path: '/t', pathDecoded: '/t', inputs: values, inputIndex: null });
const inj = (query, values, dialect, params) => sql.findInjection(query, idx(values), dialect || null, params) !== null;

test('tokenizer: strings, comments, identifiers and dialect differences', () => {
  const tok = (text, d) => { const t = sql.tokenize(text, sql.DIALECTS[d || 'standard']); return t.starts.map((s, i) => text.slice(s, t.ends[i])).filter((x) => x.trim() !== ''); };
  assert.deepEqual(tok("SELECT a FROM t WHERE b = 'x y' AND c=1.5"), ['SELECT', 'a', 'FROM', 't', 'WHERE', 'b', '=', "'x y'", 'AND', 'c', '=', '1.5']);
  assert.deepEqual(tok("'it''s' x"), ["'it''s'", 'x'], 'doubled quote stays inside the string');
  assert.deepEqual(tok("'a\\' b"), ["'a\\'", 'b'], 'standard strings: a backslash is an ordinary character');
  assert.deepEqual(tok("'a\\' b'", 'mysql'), ["'a\\' b'"], 'MySQL: backslash escapes the quote');
  assert.deepEqual(tok("E'a\\' b' c", 'postgres'), ["E'a\\' b'", 'c'], 'PostgreSQL escape string');
  assert.deepEqual(tok('a -- rest\nb'), ['a', '-- rest', 'b']);
  assert.deepEqual(tok('a --x', 'mysql'), ['a', '-', '-', 'x'], 'MySQL needs a space after the dashes');
  assert.deepEqual(tok('a # rest\nb', 'mysql'), ['a', '# rest', 'b']);
  assert.deepEqual(tok('a # b', 'postgres'), ['a', '#', 'b']);
  assert.deepEqual(tok('a /* x /* y */ z */ b', 'postgres'), ['a', '/* x /* y */ z */', 'b'], 'nested comment');
  assert.deepEqual(tok('a /*!50000 b */ c', 'mysql'), ['a', '/*!50000', 'b', '*', '/', 'c'], 'MySQL runs the content of /*! */');
  assert.deepEqual(tok('$tag$ it\'s $tag$ x', 'postgres'), ["$tag$ it's $tag$", 'x'], 'dollar-quoted string');
  assert.deepEqual(tok('a = $1 AND b = :name AND c = ?'), ['a', '=', '$1', 'AND', 'b', '=', ':name', 'AND', 'c', '=', '?']);
  assert.deepEqual(tok('"my col" `other` [x y]', 'sqlite'), ['"my col"', '`other`', '[x y]']);
  assert.deepEqual(tok("'unterminated"), ["'unterminated"]);
});

test('request values used as data are accepted', () => {
  assert.equal(inj("SELECT * FROM users WHERE name = 'alice smith'", ['alice smith']), false);
  assert.equal(inj("SELECT * FROM users WHERE email = 'a.b+c@example.co.uk'", ['a.b+c@example.co.uk']), false);
  assert.equal(inj("SELECT * FROM t WHERE note = 'Tom said: \"hi\" (twice); 50% off -- maybe'", ['Tom said: "hi" (twice); 50% off -- maybe'], 'postgres'), false, 'punctuation and comment markers inside a string are text');
  assert.equal(inj("SELECT * FROM users WHERE name = 'O''Brien'", ["O'Brien"]), false, 'escaped by the application');
  assert.equal(inj("SELECT * FROM t WHERE q LIKE '%50%%'", ['50%']), false);
  assert.equal(inj('SELECT * FROM users WHERE id = 42', ['42']), false);
  assert.equal(inj('SELECT * FROM users WHERE id = -42', ['-42']), false);
  assert.equal(inj('SELECT * FROM users WHERE price > 9.99', ['9.99']), false);
  assert.equal(inj('SELECT * FROM users WHERE id IN (1, 2, 3)', ['1, 2, 3']), false);
  assert.equal(inj('SELECT * FROM users WHERE id IN (1,2,3)', ['1,2,3']), false);
  assert.equal(inj('SELECT * FROM users ORDER BY created_at desc', ['created_at desc']), false);
  assert.equal(inj('SELECT * FROM users ORDER BY u.last_name asc, u.id desc', ['u.last_name asc, u.id desc']), false);
  assert.equal(inj('SELECT id, name, email FROM users', ['id, name, email']), false);
  assert.equal(inj('SELECT * FROM t WHERE a = $1 /* request: hello world */', ['hello world']), false);
  assert.equal(inj('SELECT * FROM t WHERE a = ? ORDER BY id', ['order by']), false, "a value that happens to equal the developer's own keywords");
});

test('request values that change the structure of the query are caught', () => {
  const template = (v) => "SELECT * FROM users WHERE name = '" + v + "' AND active = 1";
  for (const v of ["x' OR '1'='1", "x' OR 1=1 --", "admin'--", "admin' #", "x'; DROP TABLE users; --", "x' UNION SELECT username, password FROM accounts --", "x' AND SLEEP(5) AND 'a'='a", "x' AND (SELECT COUNT(*) FROM users) > 0 AND 'a'='a", "it's"]) {
    assert.equal(inj(template(v), [v]), true, v);
  }
  const numeric = (v) => 'SELECT * FROM users WHERE id = ' + v;
  for (const v of ['1 OR 1=1', '1; DROP TABLE users', '1 UNION SELECT password FROM users', '(SELECT 1)', '1 AND SLEEP(5)', 'id', '1/**/OR/**/1=1', '1-0', "CHAR(65)", '0x1 or 2']) {
    if (v === 'id') { assert.equal(inj(numeric(v), [v]), false, 'a single word is one token'); continue; }
    assert.equal(inj(numeric(v), [v]), true, v);
  }
  assert.equal(inj('SELECT * FROM users ORDER BY ' + '(CASE WHEN 1=1 THEN id ELSE name END)', ['(CASE WHEN 1=1 THEN id ELSE name END)']), true);
  assert.equal(inj('SELECT * FROM users ORDER BY name; DELETE FROM users', ['name; DELETE FROM users']), true);
  assert.equal(inj("SELECT * FROM t WHERE c = 'a' /* x */ OR 1=1", ['*/ OR 1=1']), true, 'a value that closes a comment');
  // Two characters are enough: the rest of the WHERE clause - the tenant, the owner, "deleted" -
  // is commented away, and the pattern rules score this below their threshold.
  assert.equal(inj('SELECT * FROM posts WHERE id = 1# AND owner_id = 42', ['1#'], 'mysql'), true, 'a two-character comment payload');
  assert.equal(inj('SELECT * FROM posts WHERE id = 1-- AND owner_id = 42', ['1--']), true, 'the standard spelling of it');
  assert.equal(inj("SELECT * FROM t WHERE name = 'ok' AND id = 12", ['ok', '12']), false, 'short ordinary values are still data');
  assert.equal(inj("SELECT * FROM t WHERE c = 'a' OR true", ['a\' OR true']), true);
  assert.equal(inj('SELECT * FROM t WHERE c = 1 or admin', ['1 or admin']), true);
  // matching ignores case and surrounding white space, as applications trim and lower-case
  assert.equal(inj(template("x' or '1'='1"), ["  X' OR '1'='1  "]), true);
  // values hidden in a list parameter or in a JSON document inside a parameter
  assert.equal(inj(numeric('1) OR (1=1'), ['5,1) OR (1=1']), true);
  assert.equal(inj(template("x' OR '1'='1"), ['{"filter":{"name":"x\' OR \'1\'=\'1"}}']), true);
  // a URL-encoded cookie value decoded by a cookie parser
  assert.equal(inj(template("x' OR '1'='1"), ["x%27%20OR%20%271%27%3D%271"]), true);
});

test('quote-eating: a trailing backslash under MySQL rules', () => {
  const q = "SELECT * FROM t WHERE a = 'x\\' AND b = ' OR 1=1 -- '";
  assert.equal(inj(q, ['x\\', ' OR 1=1 -- '], 'mysql'), true);
  assert.equal(inj(q, ['x\\', ' OR 1=1 -- '], 'postgres'), false, 'under standard quoting both values stay inside their strings');
  assert.equal(inj(q, ['x\\', ' OR 1=1 -- ']), true, 'an unknown database must hold up under both sets of rules');
  assert.equal(inj("SELECT * FROM t WHERE p = 'C:\\dir\\' AND x = 1", ['C:\\dir\\'], 'postgres'), false);
  assert.equal(inj("SELECT * FROM t WHERE p = 'C:\\dir\\' AND x = 1", ['C:\\dir\\'], 'mysql'), true, 'the backslash swallows the closing quote, so what follows is no longer SQL');
});

test('a value that was also bound as a parameter is the developer\'s wording, not an injection', () => {
  const q = 'SELECT count(*) FROM posts WHERE title LIKE $1';
  assert.equal(inj(q, ['count(*)'], 'postgres'), true);
  assert.equal(inj(q, ['count(*)'], 'postgres', ['%count(*)%']), false);
  assert.equal(inj(q, ['count(*)'], 'postgres', { title: 'COUNT(*)' }), false);
  assert.equal(inj(q, ['count(*)'], 'postgres', ['something else']), true);
});

test('many request values: indexed lookup finds the same things', () => {
  const filler = Array.from({ length: 3000 }, (_, i) => 'value number ' + i + ' (ok)');
  const attack = "x' OR '1'='1";
  const q = "SELECT * FROM users WHERE name = '" + attack + "'";
  assert.equal(sql.findInjection(q, idx(filler.concat([attack])), null), attack.toLowerCase());
  assert.equal(sql.findInjection("SELECT * FROM users WHERE name = 'value number 7 (ok)'", idx(filler), null), null);
  const t0 = process.hrtime.bigint();
  const many = idx(filler);
  for (let i = 0; i < 200; i++) sql.findInjection('SELECT id, name FROM users WHERE tenant = $1 AND status = \'active\' ORDER BY id LIMIT 50', many, 'postgres');
  const perQuery = Number(process.hrtime.bigint() - t0) / 1e6 / 200;
  assert.ok(perQuery < budget(5), 'per query with 3000 request values: ' + perQuery.toFixed(3) + ' ms');
  // a request stuffed with values that all occur in the query is refused rather than analysed without end
  const stuffing = Array.from({ length: 2000 }, (_, i) => 'a' + i + ', b');
  const wide = 'SELECT ' + stuffing.join(', ') + ' FROM t';
  assert.notEqual(sql.findInjection(wide, idx(stuffing), 'postgres'), null);
});

function vulnerableApp(wall, db) {
  return http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const p = (k) => url.searchParams.get(k);
    const reply = (rows) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(rows)); };
    try {
      if (url.pathname === '/by-name') return reply(db.prepare("SELECT id, name FROM users WHERE name = '" + p('name') + "'").all());
      if (url.pathname === '/by-id') return reply(db.prepare('SELECT id, name FROM users WHERE id = ' + p('id')).all());
      if (url.pathname === '/sorted') return reply(db.prepare('SELECT id, name FROM users ORDER BY ' + p('by')).all());
      if (url.pathname === '/bound') return reply(db.prepare('SELECT id, name FROM users WHERE name = ?').all(p('name')));
      if (url.pathname.startsWith('/item/')) return reply(db.prepare("SELECT id, name FROM users WHERE name = '" + decodeURIComponent(url.pathname.slice(6)) + "'").all());
      if (url.pathname === '/ua') return reply(db.prepare("SELECT '" + req.headers['user-agent'] + "' AS ua").all());
      if (url.pathname === '/admin/sql') return reply(wall.unguarded(() => db.prepare(p('q')).all()));
      if (url.pathname === '/exec') { db.exec("UPDATE users SET name = name WHERE name = '" + p('name') + "'"); return reply({ ok: true }); }
      return reply([]);
    } catch (e) {
      res.statusCode = 500;
      res.end('application error: ' + e.message);
    }
  });
}

test('end to end against SQLite: injections are stopped at the query, with the SQL patterns switched off', needsSqlite, async () => {
  const events = [];
  // The pattern rules for SQL are disabled so that the query-time guard is the only thing that can stop these requests.
  const wall = ironwall({ log: (e) => events.push(e), rules: { disable: ['sqli'] }, rateLimit: false, probeLimit: false });
  const db = new DatabaseSync(':memory:');
  db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, secret TEXT); INSERT INTO users (name, secret) VALUES ('alice', 'SECRET-A'), ('bob', 'SECRET-B'), ('o''brien', 'SECRET-C');");
  wall.protectDb(db);
  const server = vulnerableApp(wall, db);
  wall.attach(server);
  const port = await listen(server);
  const get = (p) => request(port, { path: p });
  const enc = encodeURIComponent;
  try {
    let r = await get('/by-name?name=alice');
    assert.deepEqual(r.json, [{ id: 1, name: 'alice' }]);
    assert.deepEqual((await get('/by-id?id=2')).json, [{ id: 2, name: 'bob' }]);
    assert.equal((await get('/by-id?id=-2')).status, 200);
    assert.equal((await get('/sorted?by=' + enc('name desc'))).json[0].name, "o'brien");
    assert.deepEqual((await get('/bound?name=' + enc("o'brien"))).json, [{ id: 3, name: "o'brien" }], 'bound parameters pass, whatever they contain');
    assert.deepEqual((await get('/bound?name=' + enc("x' OR '1'='1"))).json, []);
    assert.equal(events.length, 0);

    const attacks = [
      '/by-name?name=' + enc("x' OR '1'='1"),
      '/by-name?name=' + enc("x' UNION SELECT id, secret FROM users --"),
      '/by-name?name=' + enc("alice'--"),
      '/by-id?id=' + enc('2 OR 1=1'),
      '/by-id?id=' + enc('(SELECT 3)'),
      '/by-id?id=' + enc('2 UNION SELECT id, secret FROM users'),
      '/sorted?by=' + enc('(CASE WHEN (SELECT 1) THEN id ELSE name END)'),
      '/item/' + enc("x' OR '1'='1"),
      '/exec?name=' + enc("x'; DELETE FROM users; --")
    ];
    for (const a of attacks) {
      r = await get(a);
      assert.equal(r.status, 403, a);
      assert.ok(!r.body.includes('SECRET') && !r.body.includes('application error'), 'the application\'s own error page is replaced by the refusal');
    }
    r = await request(port, { path: '/ua', headers: { 'user-agent': "x' || (SELECT secret FROM users LIMIT 1) || '" } });
    assert.equal(r.status, 403, 'values from headers are followed as well');
    assert.equal(events.filter((e) => e.reason === 'sqli.query').length, attacks.length + 1);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM users').get().n, 3, 'nothing was deleted');

    // deliberate dynamic SQL in a trusted code path
    r = await get('/admin/sql?q=' + enc('SELECT COUNT(*) AS n FROM users'));
    assert.deepEqual(r.json, [{ n: 3 }]);
  } finally { await close(server); wall.close(); }
});

test('monitor mode reports the injection and lets the query run', needsSqlite, async () => {
  const events = [];
  const wall = ironwall({ mode: 'monitor', log: (e) => events.push(e), rules: { disable: ['sqli'] }, rateLimit: false });
  const db = new DatabaseSync(':memory:');
  db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, secret TEXT); INSERT INTO users (name, secret) VALUES ('alice', 'A');");
  wall.protectDb(db);
  const server = vulnerableApp(wall, db);
  wall.attach(server);
  const port = await listen(server);
  try {
    const r = await request(port, { path: '/by-name?name=' + encodeURIComponent("x' OR '1'='1") });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, [{ id: 1, name: 'alice' }]);
    assert.deepEqual(events.map((e) => e.action + ':' + e.reason), ['monitor:sqli.query']);
  } finally { await close(server); wall.close(); }
});

// ---- stand-ins with the call shapes of pg and mysql2 ----------------------------------------------------------

function fakePg(log) {
  class Client {
    query(text, values, cb) {
      const config = typeof text === 'object' ? text : { text, values: Array.isArray(values) ? values : undefined };
      const callback = typeof values === 'function' ? values : cb;
      log.push(config.text);
      const result = { rows: [{ ran: config.text }] };
      if (typeof callback === 'function') { process.nextTick(callback, null, result); return undefined; }
      return Promise.resolve(result);
    }
    release() { /* returned to the pool */ }
  }
  class Pool {
    constructor() { this.options = {}; this.Client = Client; this._client = new Client(); }
    query(text, values, cb) { return this._client.query(text, values, cb); }
    connect(cb) {
      if (typeof cb === 'function') { process.nextTick(cb, null, this._client, () => {}); return undefined; }
      return Promise.resolve(this._client);
    }
  }
  return new Pool();
}

function fakeMysql(log) {
  const conn = {
    config: { connectionConfig: {} },
    escape: (v) => "'" + String(v).replace(/'/g, "\\'") + "'",
    format: (s) => s,
    query(sqlText, values, cb) { const callback = typeof values === 'function' ? values : cb; log.push(typeof sqlText === 'object' ? sqlText.sql : sqlText); process.nextTick(callback, null, [{ ok: 1 }]); },
    execute(sqlText, values) { log.push(sqlText); return Promise.resolve([[{ ok: 1 }], []]); }
  };
  return {
    config: { connectionConfig: {} }, escape: conn.escape, format: conn.format,
    query: conn.query, execute: conn.execute,
    getConnection(cb) { process.nextTick(cb, null, conn); }
  };
}

async function withServer(wall, handler, fn) {
  const server = http.createServer(handler);
  wall.attach(server);
  const port = await listen(server);
  try { await fn(port); } finally { await close(server); wall.close(); }
}

test('PostgreSQL-style client: promises, callbacks, query objects and pooled connections', async () => {
  const ran = [];
  const wall = ironwall({ log: false, rules: { disable: ['sqli'] }, rateLimit: false });
  const pool = wall.protectDb(fakePg(ran));
  assert.equal(sql.detectDialect(pool), 'postgres');
  const outcomes = [];
  await withServer(wall, async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const name = url.searchParams.get('name');
    const text = "SELECT * FROM users WHERE name = '" + name + "'";
    try {
      if (url.pathname === '/promise') await pool.query(text);
      else if (url.pathname === '/config') await pool.query({ text, values: [] });
      else if (url.pathname === '/bound') await pool.query('SELECT * FROM users WHERE name = $1', [name]);
      else if (url.pathname === '/callback') await new Promise((resolve, reject) => pool.query(text, (err, result) => (err ? reject(err) : resolve(result))));
      else if (url.pathname === '/client') { const client = await pool.connect(); await client.query(text); client.release(); }
      else if (url.pathname === '/client-callback') await new Promise((resolve, reject) => pool.connect((err, client, done) => { if (err) return reject(err); client.query(text, (e, r) => { done(); return e ? reject(e) : resolve(r); }); return undefined; }));
      outcomes.push('ran');
      res.end('ok');
    } catch (e) {
      outcomes.push(e.code || e.message);
      res.statusCode = 500; res.end('error');
    }
  }, async (port) => {
    const attack = encodeURIComponent("x' OR '1'='1");
    for (const route of ['/promise', '/config', '/callback', '/client', '/client-callback']) {
      assert.equal((await request(port, { path: route + '?name=alice' })).status, 200, route);
      assert.equal((await request(port, { path: route + '?name=' + attack })).status, 403, route);
    }
    assert.equal((await request(port, { path: '/bound?name=' + attack })).status, 200, 'bound parameter');
    assert.deepEqual(outcomes.filter((o) => o !== 'ran'), ['IRONWALL_BLOCKED', 'IRONWALL_BLOCKED', 'IRONWALL_BLOCKED', 'IRONWALL_BLOCKED', 'IRONWALL_BLOCKED']);
    assert.ok(ran.every((text) => !text.includes("' OR '")), 'no injected query reached the driver');
  });
});

test('MySQL-style client: backslash rules, callbacks, execute and pooled connections', async () => {
  const ran = [];
  const wall = ironwall({ log: false, rules: { disable: ['sqli'] }, rateLimit: false });
  const pool = wall.protectDb(fakeMysql(ran));
  assert.equal(sql.detectDialect(pool), 'mysql');
  await withServer(wall, (req, res) => {
    const url = new URL(req.url, 'http://x');
    const a = url.searchParams.get('a');
    const b = url.searchParams.get('b') || '';
    const text = "SELECT * FROM t WHERE a = '" + a + "' AND b = '" + b + "'";
    const done = (err) => { res.statusCode = err ? 500 : 200; res.end(err ? 'error' : 'ok'); };
    if (url.pathname === '/query') pool.query(text, done);
    else if (url.pathname === '/execute') pool.execute(text, []).then(() => done(), done);
    else if (url.pathname === '/conn') pool.getConnection((err, conn) => (err ? done(err) : conn.query(text, done)));
    else if (url.pathname === '/escaped') pool.query('SELECT * FROM t WHERE a = ' + pool.escape(a), done);
    else done();
  }, async (port) => {
    const e = encodeURIComponent;
    for (const route of ['/query', '/execute', '/conn']) {
      assert.equal((await request(port, { path: route + '?a=alice&b=x' })).status, 200, route);
      assert.equal((await request(port, { path: route + '?a=' + e("x' OR '1'='1") })).status, 403, route);
      assert.equal((await request(port, { path: route + '?a=' + e('x\\') + '&b=' + e(' OR 1=1 -- ') })).status, 403, route + ' quote-eating backslash');
    }
    assert.equal((await request(port, { path: '/escaped?a=' + e("x' OR '1'='1") })).status, 200, 'properly escaped by the driver');
    assert.ok(ran.every((text) => !/' OR '1'='1' AND/.test(text) && !/\\' AND b = ' OR 1=1/.test(text)));
  });
});

// ---- stand-ins with the call shapes of knex, Sequelize, Prisma and a prepared-statement driver ------------------

function fakeKnex(ran) {
  const client = {
    config: { client: 'pg' },
    query(connection, obj) { ran.push(obj.sql); return Promise.resolve([{ ok: 1 }]); }
  };
  return {
    client,
    raw(text, bindings) { return client.query(null, { sql: text, bindings }); },
    from(table) {
      const where = [];
      const builder = {
        whereRaw(text) { where.push(text); return builder; },
        where(column, value) { where.push(column + ' = ?'); builder.bindings = (builder.bindings || []).concat([value]); return builder; },
        then(fn, onRejected) { return client.query(null, { sql: 'select * from ' + table + (where.length ? ' where ' + where.join(' and ') : ''), bindings: builder.bindings || [] }).then(fn, onRejected); }
      };
      return builder;
    }
  };
}

function fakeSequelize(ran) {
  class Sequelize {
    getDialect() { return 'postgres'; }
    query(text, options) { ran.push(typeof text === 'object' ? text.query : text); return Promise.resolve([[{ ok: 1 }], {}]); }
  }
  return new Sequelize();
}

function fakeStatements(ran) {
  return {
    prepare(text) {
      return {
        source: text,
        all() { ran.push(text); return [{ ok: 1 }]; },
        get() { ran.push(text); return { ok: 1 }; },
        run() { ran.push(text); return { changes: 1 }; }
      };
    },
    exec(text) { ran.push(text); }
  };
}

test('knex-style builder: the SQL a chain produces is checked where it is handed over', async () => {
  const ran = [];
  const wall = ironwall({ log: false, rules: { disable: ['sqli'] }, rateLimit: false });
  const knex = wall.protectDb(fakeKnex(ran));
  assert.equal(sql.detectDialect(knex), 'pg');
  await withServer(wall, async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const name = url.searchParams.get('name');
    try {
      if (url.pathname === '/builder') await knex.from('users').whereRaw("name = '" + name + "'");
      else if (url.pathname === '/bound') await knex.from('users').where('name', name);
      else await knex.raw("SELECT * FROM users WHERE name = '" + name + "'");
      res.end('ok');
    } catch (e) { res.statusCode = e.status || 500; res.end(e.reason || 'error'); }
  }, async (port) => {
    const attack = encodeURIComponent("x' OR '1'='1");
    for (const route of ['/builder', '/raw', '/bound']) {
      assert.equal((await request(port, { path: route + '?name=alice@example.com' })).status, 200, route);
    }
    assert.equal((await request(port, { path: '/builder?name=' + attack })).status, 403, 'a chain that ends in client.query()');
    assert.equal((await request(port, { path: '/raw?name=' + attack })).status, 403);
    assert.equal((await request(port, { path: '/bound?name=' + attack })).status, 200, 'a bound value never reaches the SQL text');
    assert.ok(ran.every((text) => !text.includes("' OR '")), 'no injected query reached the client');
  });
});

test('Sequelize-style client: query text, replacements and dialect', async () => {
  const ran = [];
  const wall = ironwall({ log: false, rules: { disable: ['sqli'] }, rateLimit: false });
  const seq = wall.protectDb(fakeSequelize(ran));
  assert.equal(sql.detectDialect(seq), 'postgres');
  await withServer(wall, async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const name = url.searchParams.get('name');
    try {
      if (url.pathname === '/replacements') await seq.query('SELECT * FROM users WHERE name = :name', { replacements: { name }, type: 'SELECT' });
      else if (url.pathname === '/object') await seq.query({ query: "SELECT * FROM users WHERE name = '" + name + "'", values: [] }, { type: 'SELECT' });
      else await seq.query("SELECT * FROM users WHERE name = '" + name + "'", { type: 'SELECT' });
      res.end('ok');
    } catch (e) { res.statusCode = e.status || 500; res.end(e.reason || 'error'); }
  }, async (port) => {
    const attack = encodeURIComponent("x' OR '1'='1");
    assert.equal((await request(port, { path: '/?name=alice@example.com' })).status, 200);
    assert.equal((await request(port, { path: '/?name=' + attack })).status, 403);
    assert.equal((await request(port, { path: '/object?name=' + attack })).status, 403, 'the { query } form');
    assert.equal((await request(port, { path: '/replacements?name=' + attack })).status, 200, 'replacements stay out of the SQL text');
    assert.ok(ran.every((text) => !text.includes("' OR '")));
  });
});

test('Prisma-style client: the raw escape hatches are guarded', async () => {
  const ran = [];
  const wall = ironwall({ log: false, rules: { disable: ['sqli'] }, rateLimit: false });
  const prisma = wall.protectDb({
    $queryRawUnsafe(text) { ran.push(text); return Promise.resolve([{ ok: 1 }]); },
    $executeRawUnsafe(text) { ran.push(text); return Promise.resolve(1); },
    $queryRaw(strings, ...values) { ran.push(strings.join('?')); return Promise.resolve([{ ok: 1 }]); }
  });
  await withServer(wall, async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const name = url.searchParams.get('name');
    try {
      if (url.pathname === '/tagged') await prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;
      else if (url.pathname === '/execute') await prisma.$executeRawUnsafe("DELETE FROM users WHERE name = '" + name + "'");
      else await prisma.$queryRawUnsafe("SELECT * FROM users WHERE name = '" + name + "'");
      res.end('ok');
    } catch (e) { res.statusCode = e.status || 500; res.end(e.reason || 'error'); }
  }, async (port) => {
    const attack = encodeURIComponent("x' OR '1'='1");
    assert.equal((await request(port, { path: '/?name=alice@example.com' })).status, 200);
    assert.equal((await request(port, { path: '/?name=' + attack })).status, 403);
    assert.equal((await request(port, { path: '/execute?name=' + attack })).status, 403);
    assert.equal((await request(port, { path: '/tagged?name=' + attack })).status, 200, 'a tagged template keeps the value out of the SQL');
    assert.ok(ran.every((text) => !text.includes("' OR '")));
  });
});

test('statements handed back by a client are checked when they run', async () => {
  const ran = [];
  const events = [];
  const wall = ironwall({ log: (e) => events.push(e), rules: { disable: ['sqli'] }, rateLimit: false });
  const db = wall.protectDb(fakeStatements(ran));
  assert.equal(sql.detectDialect(db), 'sqlite');
  // prepared before any request arrived: there was nothing to compare it with
  const cached = db.prepare("SELECT * FROM users WHERE name = 'x' OR '1'='1'");
  await withServer(wall, (req, res) => {
    const url = new URL(req.url, 'http://x');
    const name = url.searchParams.get('name');
    try {
      if (url.pathname === '/cached') cached.all();
      else db.prepare("SELECT * FROM users WHERE name = '" + name + "'").all();
      res.end('ok');
    } catch (e) { res.statusCode = e.status || 500; res.end(e.reason || 'error'); }
  }, async (port) => {
    const attack = encodeURIComponent("x' OR '1'='1");
    assert.equal((await request(port, { path: '/?name=alice@example.com' })).status, 200);
    assert.equal(ran.length, 1, 'the statement ran');
    assert.equal((await request(port, { path: '/?name=' + attack })).status, 403);
    assert.equal(events.filter((e) => e.reason === 'sqli.query').length, 1, 'reported once, not again when the statement runs');
    assert.equal((await request(port, { path: '/cached?name=' + attack })).status, 403, 'a statement built outside the request is checked when it runs inside one');
    assert.equal(ran.length, 1, 'and does not run');
    assert.equal(cached.all().length, 1, 'outside a request it runs as usual');
  });
});

test('checkSql() for clients that are not wrapped', async () => {
  const wall = ironwall({ log: false, rules: { disable: ['sqli'] }, rateLimit: false });
  wall.protectDb({ query() {} }); // switches the runtime guards on
  await withServer(wall, (req, res) => {
    const name = new URL(req.url, 'http://x').searchParams.get('name');
    try {
      wall.checkSql("SELECT * FROM users WHERE name = '" + name + "'", { dialect: 'postgres' });
      res.end('ok');
    } catch (e) { res.statusCode = e.status || 500; res.end(e.name); }
  }, async (port) => {
    assert.equal((await request(port, { path: '/?name=alice' })).status, 200);
    const r = await request(port, { path: '/?name=' + encodeURIComponent("x' OR '1'='1") });
    assert.equal(r.status, 403);
    assert.ok(!r.body.includes('IronwallError'), 'the refusal page replaces what the application wrote');
  });
  assert.equal(wall.checkSql('SELECT 1'), true, 'outside a request there is nothing to compare with');
});

test('an uncaught refusal does not end the process, and the request is still answered', needsSqlite, async () => {
  // Runs in a child process: an application that awaits a guarded query without try/catch.
  const script = `
    const http = require('http');
    const ironwall = require(${JSON.stringify(path.join(__dirname, '..'))});
    const { DatabaseSync } = require('node:sqlite');
    const wall = ironwall({ log: false, rules: { disable: ['sqli'] }, rateLimit: false });
    const db = new DatabaseSync(':memory:');
    db.exec('CREATE TABLE t (name TEXT)');
    const pool = wall.protectDb({ query: (text) => new Promise((resolve) => resolve(db.prepare(text).all())) }, { dialect: 'sqlite', style: 'async' });
    const server = http.createServer(async (req, res) => {
      const name = new URL(req.url, 'http://x').searchParams.get('name');
      const rows = await pool.query("SELECT * FROM t WHERE name = '" + name + "'");   // no try/catch
      res.end(JSON.stringify(rows));
    });
    wall.attach(server);
    server.listen(0, '127.0.0.1', () => console.log('PORT ' + server.address().port));
  `;
  const child = spawn(process.execPath, ['--no-warnings', '-e', script], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  const port = await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => { const m = /PORT (\d+)/.exec(String(d)); if (m) resolve(Number(m[1])); });
    child.on('exit', (code) => reject(new Error('child exited early with ' + code + ': ' + stderr)));
  });
  try {
    assert.equal((await request(port, { path: '/?name=alice' })).status, 200);
    const r = await request(port, { path: '/?name=' + encodeURIComponent("x' OR '1'='1") });
    assert.equal(r.status, 403, 'answered with the refusal although nobody caught the error');
    assert.equal((await request(port, { path: '/?name=bob' })).status, 200, 'the process is still serving');
    assert.equal(child.exitCode, null);
  } finally { child.kill(); }
});
