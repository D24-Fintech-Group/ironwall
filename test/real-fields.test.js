'use strict';

// Per-field treatment: passwords (REAL-11), prose and relaxed fields (REAL-12, SIG-35) and
// framework conventions (REAL-23), through a real server.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { budget } = require('./helpers/timing');
const list = require('../lib/core/list');
const mod = require('../lib/modules/real');
if (!list.includes(mod)) list.push(mod);
// Lets a test look at what the firewall noted about a request that it let through.
const seen = [];
list.push({ name: 'realprobe', create() { return { done(ctx) { seen.push(ctx); } }; } });

const ironwall = require('..');
const { start } = require('./helpers/app');
const { request, multipart } = require('./helpers/http');

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
// Everything a rule could object to, in one password.
const HOSTILE = 'x\' OR 1=1-- <script>alert(1)</script> ; rm -rf / $(id) ../../etc/passwd {{7*7}} ${jndi:ldap://a/b}';
const SQLI = 'x\' OR 1=1--';

const signalsOf = (ctx) => (ctx.signals === null ? [] : ctx.signals.map((s) => s.rule));

test('REAL-11: a password may contain anything, wherever the field is', async () => {
  const s = await start();
  try {
    assert.equal((await request(s.port, { path: '/t', body: { note: HOSTILE } })).status, 403, 'the same text in an ordinary field is refused');
    const names = ['password', 'passwd', 'pwd', 'pass', 'passphrase', 'current_password', 'new_password', 'old_password', 'password_confirmation',
      'confirm_password', 'passwordConfirm', 'newPassword', 'NEW-PASSWORD', 'currentPassword', 'Password'];
    for (const name of names) {
      assert.equal((await request(s.port, { path: '/account', body: { user: 'ada', [name]: HOSTILE } })).status, 200, 'JSON ' + name);
      assert.equal((await request(s.port, { path: '/account', body: 'user=ada&' + name + '=' + encodeURIComponent(HOSTILE), headers: FORM })).status, 200, 'form ' + name);
    }
    // any nesting depth
    assert.equal((await request(s.port, { path: '/account', body: { data: { attributes: { credentials: [{ password: HOSTILE }] } } } })).status, 200);
    assert.equal((await request(s.port, { path: '/account', body: 'user%5Bprofile%5D%5Bpassword%5D=' + encodeURIComponent(HOSTILE), headers: FORM })).status, 200, 'user[profile][password]');
    assert.equal((await request(s.port, { path: '/account', body: 'user.password=' + encodeURIComponent(HOSTILE), headers: FORM })).status, 200, 'user.password');
    assert.equal((await request(s.port, { path: '/account', body: 'password=' + encodeURIComponent(HOSTILE) + '&password=' + encodeURIComponent(HOSTILE), headers: FORM })).status, 200, 'sent twice');
    const mp = multipart([{ name: 'user', value: 'ada' }, { name: 'password', value: HOSTILE }]);
    assert.equal((await request(s.port, { path: '/account', body: mp.body, headers: { 'content-type': mp.contentType } })).status, 200, 'multipart');
    assert.equal((await request(s.port, { path: '/account?password=' + encodeURIComponent(HOSTILE) })).status, 200, 'query string');
    // the application receives it byte for byte
    const r = await request(s.port, { path: '/account', body: { password: HOSTILE } });
    assert.equal(JSON.parse(r.json.body).password, HOSTILE);
    assert.equal(s.wall.real.isPasswordField('user[new_password]'), true);
  } finally { await s.stop(); }
});

test('REAL-11: the exemption is exact names, never a substring, and never the rest of the request', async () => {
  const s = await start();
  try {
    for (const name of ['passwordx', 'password_hint', 'pass_note', 'compass', 'passport', 'bypass', 'mypwd_note', 'xpassword', 'pa', 'passwordpasswordpasswordpasswordpasswordpasswordpassword']) {
      assert.equal((await request(s.port, { path: '/t', body: { [name]: SQLI } })).status, 403, name + ' is an ordinary field');
      assert.equal(s.wall.real.isPasswordField(name), false, name);
    }
    // a password field does not shield its neighbours, nor its own name
    assert.equal((await request(s.port, { path: '/t', body: { password: 'hunter2', user: SQLI } })).status, 403);
    assert.equal((await request(s.port, { path: '/t', body: 'password=hunter2&user=' + encodeURIComponent(SQLI), headers: FORM })).status, 403);
    assert.equal((await request(s.port, { path: '/t', body: { password: { $ne: '' } } })).status, 400, 'an operator object where a password belongs');
  } finally { await s.stop(); }
});

test('REAL-11: type and length are checked, and nothing else', async () => {
  const s = await start();
  try {
    const shape = async (body, headers) => {
      const r = await request(s.port, { path: '/login', body, headers });
      return r.status === 200 ? 200 : r.status + ' ' + s.events[s.events.length - 1].reason;
    };
    assert.equal(await shape({ password: 'x'.repeat(1024) }), 200);
    assert.equal(await shape({ password: 'x'.repeat(1025) }), '400 input.password-shape');
    assert.equal(await shape({ password: 12345678 }), '400 input.password-shape');
    assert.equal(await shape({ password: true }), '400 input.password-shape');
    assert.equal(await shape({ password: ['a', 'b'] }), '400 input.password-shape');
    assert.equal(await shape({ password: { $gt: '' } }), '400 input.password-shape');
    assert.equal(await shape({ password: null }), 200, 'no value is not a wrong value');
    assert.equal(await shape({ password: '' }), 200, 'an empty field is how a form says "unchanged"');
    assert.equal(await shape('password=', FORM), 200);
    assert.equal(await shape('password=' + '%F0%9F%94%91'.repeat(512), FORM), 200, 'length is counted in characters, not in bytes of encoding');
    assert.equal(await shape('password=' + 'x'.repeat(1025), FORM), '400 input.password-shape');
    assert.equal(await shape('password=' + '%41'.repeat(4000), FORM), '400 input.password-shape');
    const shapes = s.events.filter((e) => e.reason === 'input.password-shape');
    assert.ok(shapes.length >= 7);
    for (const e of shapes) { assert.equal(e.action, 'block'); assert.equal(e.status, 400); assert.deepEqual(e.matches, []); }
  } finally { await s.stop(); }
});

test('REAL-11: a password never reaches a log event, an excerpt or the logged URL', async () => {
  const s = await start();
  const secret = 'Tr0ub4dor&3 "; DROP TABLE users;--';
  try {
    // refused because of another field: the event must not carry the password
    await request(s.port, { path: '/login', body: { user: SQLI, password: secret } });
    await request(s.port, { path: '/login?password=' + encodeURIComponent(secret) + '&next=' + encodeURIComponent(SQLI) });
    await request(s.port, { path: '/login', body: 'new_password=' + encodeURIComponent(secret) + '&user=' + encodeURIComponent(SQLI), headers: FORM });
    // a body that is not valid JSON is inspected as text: the excerpt is redacted
    await request(s.port, { path: '/login', body: '{"password": "hunter2-union-select", "q": "1 UNION SELECT password FROM users"', headers: { 'content-type': 'application/json' } });
    // refused for its shape: the reason says what was wrong, not what was sent
    await request(s.port, { path: '/login', body: { password: { secret } } });
    assert.ok(s.events.length >= 5);
    const log = JSON.stringify(s.events);
    assert.ok(!log.includes('Tr0ub4dor'), 'the password is not in any event');
    assert.ok(!log.includes(encodeURIComponent(secret)), 'nor its encoded form');
    assert.ok(!log.includes('hunter2-union-select'));
    assert.ok(s.events.some((e) => e.url.includes('password=[redacted]')), 'the query-string value is taken out of the logged URL');
    assert.equal(s.wall.guard.fields.redactUrl('/a?x=1&user%5Bpassword%5D=abc&y=2'), '/a?x=1&user%5Bpassword%5D=[redacted]&y=2');
    assert.equal(s.wall.guard.fields.redactUrl('/a?passwordx=abc'), '/a?passwordx=abc');
    assert.equal(s.wall.guard.fields.redactValue('user=a&password=hunter2&x=1'), 'user=a&password=[redacted]&x=1');
    assert.equal(s.wall.guard.fields.redactValue('{"new_password": "hunter2"}'), '{"new_password": "[redacted]"}');
    assert.equal(s.wall.guard.fields.redactValue(null), '');
  } finally { await s.stop(); }
});

test('REAL-11: the guard at the database still sees a password change a query', async () => {
  const handler = (req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString());
      try {
        // the mistake the runtime guard exists for: a request value pasted into a statement
        s.wall.checkSql('SELECT id FROM users WHERE name = \'ada\' AND password = \'' + body.password + '\'');
        res.end('ok');
      } catch (e) { res.statusCode = e.status || 500; res.end('refused'); }
    });
  };
  const s = await start({}, handler);
  s.wall.protectDb({ query() {} }); // switches the runtime guards on
  try {
    assert.equal((await request(s.port, { path: '/login', body: { password: 'correct horse battery staple' } })).status, 200);
    assert.equal((await request(s.port, { path: '/login', body: { password: 'x\' OR \'1\'=\'1' } })).status, 403);
    assert.ok(!JSON.stringify(s.events).includes('OR \'1\'=\'1'), 'and still does not log it');
  } finally { await s.stop(); }
});

test('REAL-11: more password fields and another length by configuration; switched off with the module', async () => {
  const s = await start({ real: { passwordFields: ['pin', 'security_answer'], passwordLength: { min: 4, max: 64 } } });
  try {
    assert.equal((await request(s.port, { path: '/t', body: { pin: SQLI } })).status, 200);
    assert.equal((await request(s.port, { path: '/t', body: { securityAnswer: SQLI } })).status, 200);
    assert.equal((await request(s.port, { path: '/t', body: { password: 'x'.repeat(65) } })).status, 400);
    assert.equal((await request(s.port, { path: '/t', body: { password: 'abc' } })).status, 400);
    assert.equal((await request(s.port, { path: '/t', body: { spin: SQLI } })).status, 403);
  } finally { await s.stop(); }
  for (const name of ['token', 'api_key', 'user_id', 'id', 'sessionId']) {
    assert.throws(() => ironwall({ log: false, real: { passwordFields: [name] } }), /credential or an identifier/, name);
  }
  assert.throws(() => ironwall({ log: false, real: { passwordLength: { max: 4 } } }), /real\.passwordLength/);
  assert.throws(() => ironwall({ log: false, real: { passwords: [] } }), /unknown option real\.passwords/);
  const off = await start({ real: false });
  try {
    assert.equal(off.wall.guard.fields, null);
    assert.equal((await request(off.port, { path: '/t', body: { password: SQLI } })).status, 403, 'without the module a password is scanned like any value');
  } finally { await off.stop(); }
});

test('REAL-12: a signature match in a field marked as prose is recorded and scored, not refused', async () => {
  const s = await start({ real: { prose: ['POST /support/tickets body.message', 'comment', 'query.q'] } });
  const text = 'Hi, my query was SELECT * FROM orders WHERE id = 1 OR 1=1; and it printed <script>alert(1)</script>. ' + SQLI;
  try {
    seen.length = 0;
    let r = await request(s.port, { path: '/support/tickets', body: { subject: 'help', message: text } });
    assert.equal(r.status, 200);
    assert.equal(JSON.parse(r.json.body).message, text, 'stored as sent');
    assert.deepEqual(signalsOf(seen[seen.length - 1]), ['input.prose-match']);
    assert.match(seen[seen.length - 1].signals[0].detail, /^[a-z0-9.-]+ in message$/);
    assert.ok(seen[seen.length - 1].risk > 0 && seen[seen.length - 1].risk < 50, 'scored, below what the default tier guards at');
    // only that field, only on that route
    assert.equal((await request(s.port, { path: '/support/tickets', body: { subject: text, message: 'hi' } })).status, 403, 'another field of the same route');
    assert.equal((await request(s.port, { path: '/other', body: { message: text } })).status, 403, 'the same field on another route');
    assert.equal((await request(s.port, { path: '/support/tickets', method: 'PUT', body: { message: text } })).status, 403, 'another method');
    // a bare name is that field in any body and any query string; query.q only the query string
    assert.equal((await request(s.port, { path: '/posts/7', body: { comment: text } })).status, 200);
    assert.equal((await request(s.port, { path: '/posts/7', body: 'comment=' + encodeURIComponent(text), headers: FORM })).status, 200);
    assert.equal((await request(s.port, { path: '/posts/7', body: { comments: [text, { comment: text }] } })).status, 403, 'comments is not comment');
    assert.equal((await request(s.port, { path: '/search?q=' + encodeURIComponent(SQLI) })).status, 200);
    assert.equal((await request(s.port, { path: '/search', body: { q: SQLI } })).status, 403);
    // the name of a prose field and the rest of the request are inspected as always
    assert.equal((await request(s.port, { path: '/posts/7', body: { comment: 'fine' }, headers: { 'x-note': SQLI } })).status, 403);
    assert.equal(s.wall.real.stats().proseMatches >= 4, true);
  } finally { await s.stop(); }
});

test('REAL-12: prose is decided where it would do harm, and a pile of matches is still a signal', async () => {
  const handler = (req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString());
      try {
        if (req.url === '/unsafe') s.wall.checkSql('INSERT INTO notes (body) VALUES (\'' + body.comment + '\')');
        res.end('ok');
      } catch (e) { res.statusCode = e.status || 500; res.end('refused'); }
    });
  };
  const s = await start({ real: { prose: ['comment', 'a', 'b', 'c', 'd'] }, routes: { '/pay': { tier: 'critical' } } }, handler);
  s.wall.protectDb({ query() {} });
  try {
    assert.equal((await request(s.port, { path: '/safe', body: { comment: SQLI } })).status, 200, 'stored with a bound parameter: harmless');
    assert.equal((await request(s.port, { path: '/unsafe', body: { comment: 'it works now, thanks' } })).status, 200);
    assert.equal((await request(s.port, { path: '/unsafe', body: { comment: 'x\'); DROP TABLE notes;--' } })).status, 403, 'the same field changing a statement is refused at the database');
    // every prose field matching at once: at most two notes, so free text alone never reaches the default threshold
    seen.length = 0;
    assert.equal((await request(s.port, { path: '/safe', body: { a: SQLI, b: SQLI, c: SQLI, d: SQLI } })).status, 200);
    assert.equal(seen[seen.length - 1].signals.length, 2);
    // on a route where a mistake costs money the same pile asks for a check (guard), which a real client passes
    const r = await request(s.port, { path: '/pay', body: { a: SQLI, b: SQLI } });
    assert.equal(r.status, 200, 'two matches stay under the critical threshold too: 28 < 30');
  } finally { await s.stop(); }
});

test('REAL-12: a field the learning store knows as long free text is prose; a credential never is', async () => {
  const s = await start();
  // stands in for the learn module: the lookup path is the real one
  const asked = [];
  s.wall.guard.modules.instances.set('learn', { api: { fieldKind(route, where, name) { asked.push(route + ' ' + where + '.' + name); return name === 'review' || name === 'token' || name === 'order_id' ? 'prose' : ''; } } });
  try {
    assert.equal((await request(s.port, { path: '/products/42/reviews', body: { review: SQLI, stars: 5 } })).status, 200);
    assert.ok(asked.includes('POST /products/:n/reviews body.review'), 'asked under the name the route is learned by');
    assert.equal((await request(s.port, { path: '/products/42/reviews', body: { title: SQLI } })).status, 403);
    assert.equal((await request(s.port, { path: '/products/42/reviews', body: { token: SQLI } })).status, 403, 'whatever was learned about it');
    assert.equal((await request(s.port, { path: '/products/42/reviews', body: { order_id: SQLI } })).status, 403);
    assert.equal((await request(s.port, { path: '/products/42/reviews', body: { nested: { review: SQLI } } })).status, 403, 'learned names are top-level fields');
  } finally { await s.stop(); }
});

test('SIG-35: one rule left out for one field, and nothing else', async () => {
  const probe = ironwall({ log: false });
  const value = '1 OR 1=1';
  const fired = probe.check(value, 'body').matches.map((m) => m.rule);
  probe.close();
  assert.ok(fired.length > 0, 'the test value must match something');
  const s = await start({ real: { relax: { 'POST /reports body.filter': fired, 'query.expr': ['sqli'] } } });
  try {
    assert.equal((await request(s.port, { path: '/reports', body: { filter: value } })).status, 200);
    assert.equal((await request(s.port, { path: '/reports', body: { other: value } })).status, 403, 'another field');
    assert.equal((await request(s.port, { path: '/elsewhere', body: { filter: value } })).status, 403, 'another route');
    assert.equal((await request(s.port, { path: '/reports', body: { filter: '<script>alert(1)</script>' } })).status, 403, 'every other rule still applies to the field');
    assert.equal((await request(s.port, { path: '/calc?expr=' + encodeURIComponent(value) })).status, 200, 'a whole category for one query field');
    assert.equal((await request(s.port, { path: '/calc?expr=' + encodeURIComponent('<script>alert(1)</script>') })).status, 403);
    assert.equal((await request(s.port, { path: '/calc', body: { expr: value } })).status, 403, 'query.expr is not body.expr');
  } finally { await s.stop(); }
});

test('SIG-35: credentials, tokens, identifiers and headers can never be exempted', () => {
  const refused = ['authorization', 'x-api-key', 'X-Api-Key', 'cookie', 'token', 'access_token', 'csrfToken', 'user_id', 'userId', 'order-id', 'id', 'uuid',
    'api_key', 'apiKey', 'client_secret', 'session', 'password', 'body.token', 'query.id', 'POST /login body.session_id', 'user.id',
    'header.x-comment', 'headers.user-agent', 'cookie.theme', 'path.slug'];
  for (const name of refused) {
    if (name !== 'password') assert.throws(() => ironwall({ log: false, real: { prose: [name] } }), /can never be exempted/, 'prose ' + name);
    if (name !== 'password') assert.throws(() => ironwall({ log: false, real: { relax: { [name]: ['sqli'] } } }), /can never be exempted/, 'relax ' + name);
  }
  // malformed lines and rules that do not exist are mistakes, not silent no-ops
  assert.throws(() => ironwall({ log: false, real: { prose: ['FETCH /x body.message'] } }), /unknown method/);
  assert.throws(() => ironwall({ log: false, real: { prose: ['POST support body.message'] } }), /must start with "\/"/);
  assert.throws(() => ironwall({ log: false, real: { prose: ['tags[]'] } }), /without brackets/);
  assert.throws(() => ironwall({ log: false, real: { prose: 'comment' } }), /array of strings/);
  assert.throws(() => ironwall({ log: false, real: { relax: { comment: ['sqli.no-such-rule'] } } }), /no rule or rule category/);
  assert.throws(() => ironwall({ log: false, real: { relax: { comment: [] } } }), /names no rule/);
  // what is allowed
  const wall = ironwall({ log: false, real: { prose: ['comment', 'body.message', 'POST /support/:id/notes text', '/reviews/* body.review'], relax: { 'query.q': ['sqli'] } } });
  wall.close();
});

test('REAL-23: Strapi filter syntax is accepted where Strapi documents it, with the operators Strapi documents', async () => {
  const s = await start({ real: { conventions: ['strapi'] } });
  try {
    const get = async (q) => (await request(s.port, { path: '/api/articles?' + q })).status;
    for (const op of ['$eq', '$eqi', '$ne', '$nei', '$lt', '$lte', '$gt', '$gte', '$in', '$notIn', '$contains', '$notContains', '$containsi', '$notContainsi',
      '$null', '$notNull', '$between', '$startsWith', '$startsWithi', '$endsWith', '$endsWithi']) {
      assert.equal(await get('filters[title][' + op + ']=hello'), 200, op);
      assert.equal((await request(s.port, { path: '/api/articles/search', body: { filters: { title: { [op]: 'hello' } } } })).status, 200, 'body ' + op);
    }
    assert.equal(await get('filters[$or][0][title][$containsi]=a&filters[$or][1][author][name][$startsWith]=b'), 200);
    assert.equal(await get('filters[$and][0][$not][views][$between][0]=1&filters[$and][0][$not][views][$between][1]=9'), 200);
    assert.equal(await get('filters%5Bid%5D%5B%24in%5D%5B0%5D=3&filters%5Bid%5D%5B%24in%5D%5B1%5D=6'), 200, 'percent-encoded brackets');
    assert.equal(await get('populate[author][filters][name][$eq]=ada&populate[author][fields][0]=name'), 200, 'filters nested in populate');
    assert.equal(await get('sort[0]=title:asc&fields[0]=title&pagination[page]=1&pagination[pageSize]=10&populate=*'), 200);
    assert.equal((await request(s.port, { path: '/api/articles/search', body: { filters: { $or: [{ title: { $containsi: 'a' } }, { $not: { views: { $lt: 3 } } }] } } })).status, 200);

    // operators Strapi does not document stay what they are everywhere else: attacks
    for (const op of ['$where', '$regex', '$function', '$expr', '$nin', '$exists', '$elemMatch']) {
      assert.equal(await get('filters[title][' + op + ']=1'), 403, op + ' in the query string');
      assert.equal((await request(s.port, { path: '/api/articles/search', body: { filters: { title: { [op]: '1' } } } })).status, 403, op + ' in the body');
    }
    // documented operators outside the filter parameter
    assert.equal(await get('user[$ne]=1'), 403);
    assert.equal(await get('sort[$gt]=1'), 403, 'sort takes no operators');
    assert.equal(await get('pagination[$gt]=1'), 403);
    assert.equal(await get('populate[author][name][$eq]=x'), 403, 'populate takes operators only inside a nested filters');
    assert.equal((await request(s.port, { path: '/api/articles/search', body: { name: { $eq: 'a' } } })).status, 403);
    assert.equal((await request(s.port, { path: '/api/articles/search', body: { data: { filters: { name: { $eq: 'a' } } } } })).status, 403, 'only a top-level filters key');
    assert.equal((await request(s.port, { path: '/api/login', body: { username: { $ne: null }, filters: {} } })).status, 403);
    assert.equal((await request(s.port, { path: '/api/articles', body: 'filters%5Btitle%5D%5B%24eq%5D=x', headers: FORM })).status, 403, 'the convention is the query string and JSON, not form bodies');
    // values and the rest of a name are inspected as always
    assert.equal(await get('filters[title][$eq]=' + encodeURIComponent(SQLI)), 403);
    assert.equal(await get('filters[' + encodeURIComponent('a\' OR 1=1--') + '][$eq]=1'), 403);
    assert.equal((await request(s.port, { path: '/api/articles/search', body: { filters: { title: { $eq: SQLI } } } })).status, 403);
    assert.deepEqual(s.wall.real.stats().conventions, ['strapi']);
  } finally { await s.stop(); }
});

test('REAL-23: without Strapi every operator is refused; with the package installed it is found without configuration', async () => {
  const plain = await start();
  try {
    assert.deepEqual(plain.wall.real.stats().conventions, [], 'this repository does not depend on Strapi');
    assert.equal((await request(plain.port, { path: '/api/articles?filters[title][$eq]=hello' })).status, 403);
    assert.equal((await request(plain.port, { path: '/api/articles', body: { filters: { title: { $eq: 'hello' } } } })).status, 403);
  } finally { await plain.stop(); }

  // an application directory that has @strapi/strapi installed
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ironwall-strapi-'));
  const pkg = path.join(dir, 'node_modules', '@strapi', 'strapi');
  fs.mkdirSync(pkg, { recursive: true });
  fs.writeFileSync(path.join(pkg, 'package.json'), JSON.stringify({ name: '@strapi/strapi', version: '5.0.0', main: 'index.js' }));
  fs.writeFileSync(path.join(pkg, 'index.js'), 'throw new Error("the firewall must not load the framework");\n');
  const cwd = process.cwd();
  process.chdir(dir);
  let found;
  try { found = await start(); } finally { process.chdir(cwd); }
  try {
    assert.deepEqual(found.wall.real.stats().conventions, ['strapi']);
    assert.equal((await request(found.port, { path: '/api/articles?filters[title][$eq]=hello' })).status, 200);
    assert.equal((await request(found.port, { path: '/api/articles?filters[title][$where]=1' })).status, 403);
    const report = found.wall.guard.startup();
    assert.ok(report.findings.some((f) => f.module === 'real' && f.check === 'framework conventions' && /found @strapi\/strapi/.test(f.detail)));
  } finally { await found.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
  // an explicit empty list switches the discovery off
  const none = ironwall({ log: false, real: { conventions: [] } });
  assert.deepEqual(none.real.stats().conventions, []);
  none.close();
  assert.throws(() => ironwall({ log: false, real: { conventions: ['rails'] } }), /unknown convention/);
});

test('field treatment costs nothing it does not need: hostile input stays linear and nothing throws', () => {
  const wall = ironwall({ log: false, real: { conventions: ['strapi'], prose: ['comment'] } });
  const fp = wall.guard.fields;
  const ctx = wall.guard._miniContext(null);
  const big = 'filters' + '[a]'.repeat(20000) + '[$eq]';
  const t0 = process.hrtime.bigint();
  for (const name of [big, '['.repeat(65536), ']'.repeat(65536), 'a.'.repeat(30000), 'password'.repeat(8000), '$'.repeat(65536), '']) {
    assert.doesNotThrow(() => fp.pair(ctx, name, 2));
    assert.doesNotThrow(() => fp.enter(ctx, fp.ROOT, name, 0, 16));
    assert.equal(typeof fp.redactUrl('/x?' + name + '=1'), 'string');
    assert.equal(typeof fp.redactValue(name + '=secret'), 'string');
  }
  assert.ok(Number(process.hrtime.bigint() - t0) / 1e6 < budget(200), 'seven 64 KiB names in well under 200 ms');
  for (const odd of [undefined, 0, {}, [], Symbol.iterator]) assert.equal(fp.password(ctx, odd, false) === null || fp.password(ctx, odd, false).id === 'input.password-shape', true);
  wall.close();
});
