'use strict';

// What the learning module hands to people and to other modules: the open decisions, the
// proposed configuration and its two commands, the reviewed file that learn.apply switches
// on, and the lookups other modules use. Also the acceptance check that nothing which needs
// knowledge of the application refuses a request.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('http');
const list = require('../lib/core/list');
const learn = require('../lib/modules/learn');
if (!list.includes(learn)) list.unshift(learn);
const ironwall = require('..');
const R = require('../lib/core/request');
const { LEARNED_FILE, QUEUE_FILE, STORE_FILE } = require('../lib/core/learn');
const decisionsCmd = require('../lib/cli/decisions');
const applyCmd = require('../lib/cli/apply');
const { listen, close, request, echo } = require('./helpers/http');

test.after(() => { for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true }); });

const MINUTE = 60000;
const DAY = 86400000;

/** A module that asks one question at startup, has two rules, and remembers how the firewall classed each request. */
function demo(seen) {
  return {
    name: 'demo',
    rules: [
      { id: 'demo.app', title: 'needs to know the application', certainty: 'app', weight: 5, category: 'test' },
      { id: 'demo.blocked', title: 'confirmed', certainty: 'confirmed', weight: 5, category: 'test' }
    ],
    create(guard) {
      return {
        start(report) { report.decision({ id: 'demo.tenant-header', module: 'demo', question: 'Which header carries the tenant?', suggestion: 'x-tenant', evidence: 'seen on 9 of 10 requests' }); },
        head(ctx) {
          if (seen) seen.push({ key: R.routeKey(ctx), tier: ctx.tier, public: ctx.route === null ? undefined : ctx.route.public });
          const h = ctx.req.headers['x-trip'];
          if (h === 'observe') { guard.modules.instances.get('learn').api.observe(ctx, 'plan', 'gold'); return null; }
          return typeof h === 'string' ? { id: 'demo.' + h, detail: 'tripped' } : null;
        }
      };
    }
  };
}

async function start(t, options, seen) {
  const def = demo(seen);
  list.push(def);
  // Only this module and the demo rules: what other modules make of the traffic is their tests' business.
  const others = {};
  for (const m of list) if (m !== learn && m.name !== def.name) others[m.name] = false;
  const clock = { t: 1700000000000 };
  const events = [];
  let wall;
  try {
    wall = ironwall(Object.assign(others, {
      log: (e) => events.push(e), trustProxy: 'loopback', rateLimit: false,
      identify: (req) => (req.headers['x-user'] ? { user: req.headers['x-user'] } : null)
    }, options, { learn: Object.assign({ now: () => clock.t }, options && options.learn && options.learn.dir ? null : { persist: false }, options && options.learn) }));
  } catch (e) {
    list.splice(list.indexOf(def), 1);
    throw e;
  }
  const server = http.createServer(echo);
  wall.attach(server);
  const port = await listen(server);
  let stopped = false;
  const stop = async () => {
    if (stopped) return;
    stopped = true;
    await close(server);
    wall.learn.close();
    wall.close();
    list.splice(list.indexOf(def), 1);
  };
  t.after(stop);
  const send = async (n, opts) => {
    const o = opts || {};
    const headers = Object.assign({ 'x-forwarded-for': '198.51.100.' + n, 'user-agent': 'client-' + n + '/1.0' }, o.headers);
    if (o.user) { headers['x-user'] = o.user; headers.authorization = 'Bearer session-of-' + o.user; }
    const res = await request(port, { path: o.path || '/page', method: o.method, body: o.body, headers });
    await new Promise((resolve) => setImmediate(resolve));
    return res;
  };
  return { wall, port, events, clock, send, stop, inst: wall.guard.modules.instances.get('learn') };
}

// Temporary directories go once every store of this file has been closed: a store that still has
// something to write would put its directory back.
const dirs = [];
function tmpdir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ironwall-learn-'));
  dirs.push(dir);
  return dir;
}

function io(cwd, json) {
  const out = [];
  const err = [];
  return { json: json === true, cwd, out: (s) => out.push(s), err: (s) => err.push(s), text: () => out.join('\n'), errors: () => err.join('\n') };
}

/** A day of an ordinary application: public pages, a sign-in population, a money route, a partner origin, an attacker. */
async function traffic({ send, clock }) {
  for (let n = 1; n <= 3; n++) await send(n, { path: '/health' });
  clock.t += 11 * MINUTE; // clients 1 to 3 are no longer new
  for (let i = 0; i < 4; i++) {
    for (let n = 1; n <= 3; n++) {
      await send(n, { path: '/health' });
      await send(n, { path: '/admin/users' });
      await send(n, { path: '/assets/app.3f9a.js' });
      await send(n, { path: '/assets/site.css' });
      await send(n, { path: '/contact', method: 'POST', body: { email: 'a@example.com', message: 'hello' } });
    }
  }
  for (let i = 0; i < 4; i++) {
    for (const user of ['ada', 'grace']) {
      await send(10, { user, path: '/v1/transfers', method: 'POST', body: { amount: 5, to: 'acct-1' } });
      await send(10, { user, path: '/orders/' + (100 + i), headers: { origin: 'https://app.acme.example' } });
    }
  }
  // an attacker asks from an origin of its own, anonymously and often
  for (let i = 0; i < 80; i++) await send(66, { path: '/orders/7', headers: { origin: 'https://evil.example' } });
}

test('open decisions come from traffic and from the modules, each with a suggestion, its evidence, a stable id and an age', async (t) => {
  const ctx = await start(t);
  const { wall, clock } = ctx;
  const early = wall.learn.decisions();
  assert.ok(early.some((d) => d.id === 'demo.tenant-header'), 'before any traffic: what a module asked');
  assert.deepEqual(early.filter((d) => d.module === 'learn'), [], 'and nothing derived yet');
  await traffic(ctx);
  const open = wall.learn.decisions();
  const by = new Map(open.map((d) => [d.id, d]));

  const health = by.get('route.public:GET /health');
  assert.ok(health, 'a route that answers without a credential');
  assert.equal(health.suggestion, 'routes["GET /health"].public = true');
  assert.match(health.evidence, /15 of 15 requests carried no credential and were answered 2xx/);
  assert.deepEqual(health.answer, { route: 'GET /health', set: { public: true } });

  assert.equal(by.get('route.public:GET /admin/users').suggestion, 'routes["GET /admin/users"].public = false', 'a name that says "not for everybody" is not suggested as public');
  assert.match(by.get('route.public:GET /assets/*').evidence, /^2 files/, 'static files are one decision per folder');
  assert.equal(by.has('route.public:GET /assets/site.css'), false);

  const transfers = by.get('route.tier:POST /v1/transfers');
  assert.ok(transfers, 'a state-changing route without a tier');
  assert.equal(transfers.suggestion, 'routes["POST /v1/transfers"].tier = "critical"');
  assert.match(transfers.evidence, /100% with a credential/);
  assert.equal(by.get('route.tier:POST /contact').answer.set.tier, 'public', 'an anonymous form is not a money route');
  assert.equal(by.has('route.tier:GET /health'), false, 'reading routes are not asked for a tier');

  assert.equal(by.get('origin:https://app.acme.example').answer.allow, true, 'signed-in requests the application answered');
  const evil = by.get('origin:https://evil.example');
  assert.ok(evil, 'asked about');
  assert.equal(evil.answer.allow, false, 'eighty anonymous requests do not make an origin trusted');
  assert.match(evil.suggestion, /^deny/);

  const asked = by.get('demo.tenant-header');
  assert.deepEqual([asked.module, asked.suggestion, asked.kind], ['demo', 'x-tenant', 'startup']);
  assert.ok(open.every((d) => d.question.length > 10 && typeof d.since === 'number'), 'every decision is a question with an age');

  clock.t += 3 * DAY;
  const later = wall.learn.decisions();
  assert.deepEqual(later.map((d) => d.id), open.map((d) => d.id), 'ids are stable');
  assert.equal(later.find((d) => d.id === 'route.public:GET /health').ageDays, 3);
  assert.equal(later.find((d) => d.id === 'demo.tenant-header').ageDays, 3);
});

test('the proposal is a plain options object, and one command writes it for review', async (t) => {
  const cwd = tmpdir();
  const ctx = await start(t, { learn: { dir: path.join(cwd, '.ironwall') } });
  await traffic(ctx);
  const proposed = ctx.wall.learn.proposal();
  assert.equal(proposed.routes['GET /health'].public, true);
  assert.equal(proposed.routes['POST /v1/transfers'].tier, 'critical');
  assert.deepEqual([proposed.routes['POST /contact'].public, proposed.routes['POST /contact'].tier], [true, 'public']);
  assert.deepEqual(proposed.csrf, { trustedOrigins: ['https://app.acme.example'] });
  assert.equal(proposed.learn.decided['origin:https://evil.example'], 'deny');
  assert.equal(JSON.stringify(proposed), JSON.stringify(JSON.parse(JSON.stringify(proposed))), 'plain data');

  // the commands read the file the firewall writes
  const empty = io(tmpdir());
  assert.equal(decisionsCmd.run([], empty), 0);
  assert.match(empty.text(), /Nothing has been learned yet/);
  const nothing = io(tmpdir());
  assert.equal(applyCmd.run([], nothing), 1, 'nothing to apply is an error, not an empty file');

  assert.equal(ctx.wall.learn.flush(), true);
  const asJson = io(cwd, true);
  assert.equal(decisionsCmd.run([], asJson), 0);
  const listed = JSON.parse(asJson.text());
  assert.deepEqual(listed.map((d) => d.id).sort(), ctx.wall.learn.decisions().map((d) => d.id).sort(), 'the command shows what the running firewall has, the modules\' questions included');
  const asTable = io(cwd);
  assert.equal(decisionsCmd.run([], asTable), 0);
  assert.match(asTable.text(), /AGE {3}DECISION/);
  assert.match(asTable.text(), /route\.public:GET \/health +routes\["GET \/health"\]\.public = true/);
  assert.match(asTable.text(), /Which header carries the tenant\?/);

  const dry = io(cwd);
  assert.equal(applyCmd.run(['--dry-run'], dry), 0);
  assert.equal(fs.existsSync(path.join(cwd, LEARNED_FILE)), false, '--dry-run writes nothing');
  const written = io(cwd);
  assert.equal(applyCmd.run([], written), 0);
  assert.match(written.text(), /takes effect when the firewall is started with {2}learn: \{ apply: true \}/);
  const file = JSON.parse(fs.readFileSync(path.join(cwd, LEARNED_FILE), 'utf8'));
  assert.equal(file.ironwall, 'learned');
  assert.deepEqual(file.options, JSON.parse(JSON.stringify(proposed)));
  assert.ok(file.decisions.length >= 6 && file.decisions.every((d) => d.question && d.suggestion !== undefined), 'the evidence is in the file for the reviewer');
  assert.deepEqual(file.observed['POST /v1/transfers'].body, { amount: 'number', to: 'string' }, 'the observed shape: names and types');
  assert.ok(!JSON.stringify(file).includes('acct-1'), 'never a value');
  const elsewhere = io(cwd);
  assert.equal(applyCmd.run(['--write', 'config/learned.json'], elsewhere), 0);
  assert.equal(fs.existsSync(path.join(cwd, 'config', 'learned.json')), true);

  // a second process that only wants to look (a report, a build gate) reads the store and never writes over it
  const stored = fs.readFileSync(path.join(cwd, '.ironwall', STORE_FILE), 'utf8');
  const reader = await start(t, { learn: { dir: path.join(cwd, '.ironwall'), readOnly: true } });
  assert.deepEqual(reader.inst.api.routes().map((r) => r.key).sort(), ctx.inst.api.routes().map((r) => r.key).sort());
  await reader.send(1, { path: '/somewhere-new' });
  assert.equal(reader.wall.learn.flush(), false);
  await reader.stop();
  assert.equal(fs.readFileSync(path.join(cwd, '.ironwall', STORE_FILE), 'utf8'), stored);
});

test('nothing is applied silently: the reviewed file takes effect only with learn.apply, and then closes its decisions', async (t) => {
  const cwd = tmpdir();
  const dir = path.join(cwd, '.ironwall');
  const file = path.join(cwd, LEARNED_FILE);
  const first = await start(t, { learn: { dir } });
  await traffic(first);
  first.wall.learn.flush();
  await first.stop();
  assert.equal(applyCmd.run([], io(cwd)), 0);
  const cross = { path: '/orders/9', method: 'POST', body: { a: 1 }, headers: { origin: 'https://app.acme.example', cookie: 'session=0123456789abcdef' } };

  // the file is there; a firewall that was not told to read it behaves as before
  const seenWithout = [];
  const without = await start(t, { learn: { dir } }, seenWithout);
  await without.send(1, { path: '/health' });
  await without.send(1, { path: '/v1/transfers', method: 'POST', body: { amount: 1 } });
  assert.deepEqual(seenWithout.map((s) => [s.key, s.tier, s.public]), [['GET /health', 'sensitive', undefined], ['POST /v1/transfers', 'sensitive', undefined]]);
  assert.equal((await without.send(2, cross)).status, 403, 'the origin is not trusted yet');
  assert.ok(without.wall.learn.decisions().some((d) => d.id === 'route.public:GET /health'), 'and the decisions stay open');
  assert.ok(without.wall.report().decisions.some((d) => d.id === 'route.public:GET /health'), 'the startup report lists them too');
  await without.stop();

  const seen = [];
  const applied = await start(t, { learn: { dir, apply: file } }, seen);
  await applied.send(1, { path: '/health' });
  await applied.send(1, { path: '/health/deep' });
  await applied.send(1, { path: '/v1/transfers', method: 'POST', body: { amount: 1 } });
  await applied.send(1, { path: '/assets/other.js' });
  assert.deepEqual(seen.map((s) => [s.key, s.tier, s.public]), [
    ['GET /health', 'sensitive', true],
    ['GET /health/deep', 'sensitive', undefined],
    ['POST /v1/transfers', 'critical', undefined],
    ['GET /assets/other.js', 'sensitive', true]
  ], 'exactly the learned routes, with what was reviewed');
  assert.equal((await applied.send(2, cross)).status, 200, 'the reviewed origin is trusted');
  assert.equal((await applied.send(2, Object.assign({}, cross, { headers: { origin: 'https://evil.example', cookie: 'session=0123456789abcdef' } }))).status, 403);
  const open = applied.wall.learn.decisions().map((d) => d.id);
  for (const id of ['route.public:GET /health', 'route.tier:POST /v1/transfers', 'origin:https://app.acme.example', 'origin:https://evil.example']) {
    assert.equal(open.includes(id), false, id + ' is closed');
  }
  assert.deepEqual(applied.wall.learn.stats().applied.routes, 6);
  assert.ok(applied.wall.report().findings.some((f) => f.check === 'learn.applied' && f.level === 'ok'));
  applied.wall.learn.flush();
  await applied.stop();

  // writing again keeps what was reviewed: applied answers are no longer proposed, and must not vanish from the file
  const before = JSON.parse(fs.readFileSync(file, 'utf8')).options;
  const again = io(cwd, true);
  assert.equal(applyCmd.run([], again), 0);
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')).options, before);
  assert.equal(JSON.parse(again.text()).added, 0);
});

test('the options win over the reviewed file, and a file that cannot be used stops the start instead of being skipped', async (t) => {
  const cwd = tmpdir();
  const file = path.join(cwd, LEARNED_FILE);
  fs.writeFileSync(file, JSON.stringify({ ironwall: 'learned', schema: 1, options: {
    routes: { 'POST /v1/transfers': { tier: 'authenticated' }, 'GET /users/:n': { public: false, rules: { modes: { 'demo.blocked': 'learn' } } } },
    rules: { modes: { 'demo.blocked': 'guard' } }
  } }));
  const seen = [];
  const ctx = await start(t, { routes: [{ path: '/v1/transfers', tier: 'critical' }], learn: { apply: file } }, seen);
  await ctx.send(1, { path: '/v1/transfers', method: 'POST', body: { amount: 1 } });
  assert.equal(seen[0].tier, 'critical', 'a route the options declare is matched first');
  assert.equal((await ctx.send(1, { headers: { 'x-trip': 'blocked' } })).status, 429, 'rules.modes of the file: guard');
  assert.equal((await ctx.send(2, { path: '/users/42', headers: { 'x-trip': 'blocked' } })).status, 200, 'per-route mode of the file: learn on that route');
  await ctx.stop();

  const own = await start(t, { rules: { modes: { 'demo.blocked': 'block' } }, learn: { apply: file } });
  assert.equal((await own.send(1, { headers: { 'x-trip': 'blocked' } })).status, 403, 'a mode the options name stays');
  await own.stop();

  const absent = await start(t, { learn: { apply: path.join(cwd, 'not-there.json') } });
  assert.ok(absent.wall.report().findings.some((f) => f.check === 'learn.applied' && f.level === 'info'), 'no file yet is not an error');
  await absent.stop();

  for (const [content, expected] of [
    ['{ not json', /is not valid JSON/],
    [JSON.stringify({ name: 'something-else' }), /is not a file written by "ironwall apply"/],
    [JSON.stringify({ ironwall: 'learned', schema: 1, options: { mode: 'off' } }), /unknown setting "options\.mode"/],
    [JSON.stringify({ ironwall: 'learned', schema: 1, options: { routes: { 'GET /x': { tier: 'vip' } } } }), /tier must be one of/],
    [JSON.stringify({ ironwall: 'learned', schema: 1, options: { csrf: { trustedOrigins: ['javascript:alert(1)'] } } }), /not an origin/]
  ]) {
    fs.writeFileSync(file, content);
    await assert.rejects(start(t, { learn: { apply: file } }), (e) => e instanceof TypeError && expected.test(e.message));
  }
  assert.throws(() => ironwall({ log: false, learn: { promoteAfter: 'soon' } }), /learn\.promoteAfter must be a duration/);
  assert.throws(() => ironwall({ log: false, learn: { surprise: 1 } }), /unknown option "learn\.surprise"/);
});

test('one command reverses a move: ironwall decisions --demote / --promote reaches the running firewall', async (t) => {
  const cwd = tmpdir();
  const dir = path.join(cwd, '.ironwall');
  const ctx = await start(t, { learn: { dir } });
  assert.equal((await ctx.send(1, { headers: { 'x-trip': 'blocked' } })).status, 403);
  const out = io(cwd);
  assert.equal(decisionsCmd.run(['--demote', 'demo.blocked'], out), 0);
  assert.match(out.text(), /demote demo\.blocked was left in/);
  assert.equal(fs.existsSync(path.join(dir, QUEUE_FILE)), true);
  ctx.inst.sweep(); // what the firewall does every 30 seconds
  assert.equal(ctx.wall.policy.state('demo.blocked'), 'guard');
  assert.equal(fs.existsSync(path.join(dir, QUEUE_FILE)), false, 'taken once');
  assert.deepEqual(ctx.events.filter((e) => e.action === 'demote').map((e) => [e.rule, e.reason, e.automatic]), [['demo.blocked', 'operator (ironwall decisions)', false]]);
  assert.equal(decisionsCmd.run(['--promote', 'demo.blocked'], io(cwd)), 0);
  ctx.inst.sweep();
  assert.equal(ctx.wall.policy.state('demo.blocked'), 'block');
  assert.equal((await ctx.send(2, { headers: { 'x-trip': 'blocked' } })).status, 403);
  assert.equal(decisionsCmd.run(['--demote', 'not a rule'], io(cwd)), 2);
  // a request file nobody signed: whatever reached the directory, it did not come from the operator
  fs.writeFileSync(path.join(dir, QUEUE_FILE), '{"ironwall":"requests","schema":1,"mac":"' + '0'.repeat(64) + '","data":[{"action":"demote","rule":"demo.blocked","to":"learn"}]}');
  ctx.inst.sweep();
  assert.equal(ctx.wall.policy.state('demo.blocked'), 'block', 'a file signed with nothing moves no rule');
  assert.equal(fs.existsSync(path.join(dir, QUEUE_FILE)), false, 'and it is taken away either way');
});

test('a deployment with its own secret ignores queued requests that are not signed with it', async (t) => {
  const cwd = tmpdir();
  const dir = path.join(cwd, '.ironwall');
  const ctx = await start(t, { secret: 'a-deployment-secret-of-at-least-32-chars', learn: { dir } });
  const saved = process.env.IRONWALL_SECRET;
  t.after(() => { if (saved === undefined) delete process.env.IRONWALL_SECRET; else process.env.IRONWALL_SECRET = saved; });
  delete process.env.IRONWALL_SECRET;
  decisionsCmd.run(['--demote', 'demo.blocked'], io(cwd));
  ctx.inst.sweep();
  assert.equal(ctx.wall.policy.state('demo.blocked'), 'block');
  assert.ok(ctx.events.some((e) => e.action === 'warning' && /was ignored because it is not signed|signature does not match/.test(e.message)));
  process.env.IRONWALL_SECRET = 'a-deployment-secret-of-at-least-32-chars';
  decisionsCmd.run(['--demote', 'demo.blocked'], io(cwd));
  ctx.inst.sweep();
  assert.equal(ctx.wall.policy.state('demo.blocked'), 'guard');
});

test('ACC-06: with no configuration, a rule that needs knowledge of the application never refuses a request', async (t) => {
  // A module that raises an app-certainty finding from every hook, on every request, asking for the worst.
  const nosy = {
    name: 'nosy',
    rules: [{ id: 'nosy.unknown-shape', title: 'does not match what the application usually gets', certainty: 'app', category: 'test', status: 403, strikes: 10 }],
    create() {
      const finding = () => ({ id: 'nosy.unknown-shape', status: 403, strikes: 10, detail: 'every request' });
      return { pre: finding, head: finding, body: finding };
    }
  };
  list.push(nosy);
  const events = [];
  const wall = ironwall({ log: (e) => events.push(e) }); // nothing configured but a place to collect the log
  const server = http.createServer(echo);
  wall.attach(server);
  const port = await listen(server);
  t.after(async () => { await close(server); wall.learn.close(); wall.close(); list.splice(list.indexOf(nosy), 1); });

  const pages = ['about', 'pricing', 'blog', 'contact', 'careers', 'press', 'terms', 'privacy', 'help', 'status', 'partners', 'events'];
  let sent = 0;
  let refused = 0;
  for (const page of pages) {
    for (const res of [
      await request(port, { path: '/' + page }),
      await request(port, { path: '/api/' + page, method: 'POST', body: { title: 'About ' + page, visible: true } }),
      await request(port, { path: '/forms/' + page, method: 'POST', body: 'name=Ada&topic=' + page, headers: { 'content-type': 'application/x-www-form-urlencoded' } })
    ]) { sent++; if (res.status !== 200) refused++; }
  }
  const mine = events.filter((e) => e.reason === 'nosy.unknown-shape');
  assert.ok(mine.length >= 2 * sent, 'each finding was reported: ' + mine.length);
  assert.ok(mine.every((e) => e.action === 'monitor' && e.state === 'learn'), 'reported, never acted on');
  // Whatever else is registered: nothing that acted on a request was a rule that needs knowledge of the application.
  const certainty = new Map(wall.policy.rules().map((r) => [r.id, r.certainty]));
  const acted = events.filter((e) => e.action === 'block' || e.action === 'guard');
  assert.deepEqual(acted.filter((e) => certainty.get(e.reason) === 'app').map((e) => e.reason), []);
  assert.ok(refused <= acted.length, 'every refusal is accounted for by a rule that is sure');
  if (acted.length === 0) assert.equal(refused, 0, 'every request reached the application');
  assert.deepEqual(wall.bans(), [], 'and its strikes banned nobody');
  // every rule any registered module declares with certainty "app" is in learn
  const app = wall.policy.rules().filter((r) => r.certainty === 'app');
  assert.ok(app.length >= 1);
  assert.deepEqual(app.filter((r) => r.state !== 'learn').map((r) => r.id), []);
  assert.equal(wall.learn.stats().persist, false, 'a test run leaves no state behind');
  // and the same finding from a rule that is sure is refused: the difference is the certainty, nothing else
  assert.equal(wall.learn.promote('nosy.unknown-shape', 'block'), true);
  assert.equal((await request(port, { path: '/about' })).status, 403);
});

test('ACC-06: the rule that waits for the team shows up in the open decisions, and time alone never switches it on', async (t) => {
  const ctx = await start(t, { learn: { promoteAfter: '7d', promoteRequests: 10 } });
  for (let i = 0; i < 6; i++) await ctx.send(66, { headers: { 'x-trip': 'app' } });
  for (let i = 0; i < 12; i++) await ctx.send(1, { user: 'ada' });
  ctx.clock.t += 365 * DAY;
  assert.equal(ctx.wall.learn.evaluate().includes('demo.app'), false);
  assert.equal(ctx.wall.policy.state('demo.app'), 'learn');
  assert.equal((await ctx.send(66, { headers: { 'x-trip': 'app' } })).status, 200);
  const d = ctx.wall.learn.decisions().find((x) => x.id === 'rule.ready:demo.app');
  assert.ok(d);
  assert.match(d.evidence, /^7 hits from 1 client, none/);
  assert.equal(ctx.wall.learn.proposal().rules.modes['demo.app'], 'guard');
});

test('for other modules: the route inventory, known routes, field kinds, weighted facets and small tallies', async (t) => {
  const ctx = await start(t);
  const api = ctx.inst.api;
  assert.deepEqual(api.routes(), []);
  assert.equal(api.knowsRoute('GET /orders/:n'), false);
  assert.equal(api.knowsRoute(null), false, 'never throws');
  const review = 'The parcel arrived two days late but the driver was friendly and helpful.';
  for (let i = 0; i < 24; i++) {
    await ctx.send(1 + (i % 4), { user: 'user-' + (i % 4), path: '/orders/' + (500 + i) + '?expand=items', method: 'POST', body: { rating: 5, review, sku: 'A-' + i } });
  }
  await ctx.send(9, { path: '/missing' , headers: { 'x-trip': 'observe' } });
  const routes = api.routes();
  assert.deepEqual(routes.map((r) => [r.key, r.method, r.path, r.tier, r.hits, r.state]), [['POST /orders/:n', 'POST', '/orders/:n', 'sensitive', 24, 'learning'], ['GET /missing', 'GET', '/missing', 'sensitive', 1, 'learning']]);
  assert.ok(routes[0].firstSeen > 0 && routes[0].lastSeen >= routes[0].firstSeen);
  assert.equal(api.knowsRoute('POST /orders/:n'), true);
  assert.equal(api.knowsRoute('GET /missing'), false);
  assert.equal(api.fieldKind('POST /orders/:n', 'body', 'review'), 'prose');
  assert.equal(api.fieldKind('POST /orders/:n', 'body', 'sku'), 'string');
  assert.equal(api.fieldKind('POST /orders/:n', 'body', 'rating'), 'number');
  assert.equal(api.fieldKind('POST /orders/:n', 'query', 'expand'), 'string');
  assert.equal(api.fieldKind('POST /orders/:n', 'body', 'absent'), '');
  assert.deepEqual(api.seen('POST /orders/:n', 'type').map((v) => v.value), ['application/json']);
  // a module's own facet, counted by how much the client is trusted (client 9 is new and anonymous)
  assert.equal(api.count('GET /missing', 'plan', 'gold'), 0.1);
  assert.equal(api.distinct('GET /missing', 'plan'), 1);
  assert.equal(api.set('key', 'x-api-key', { count: 2 }), true);
  assert.deepEqual(api.get('key', 'x-api-key'), { count: 2 });
  assert.equal(api.get('key', 'unknown'), undefined);
  const stats = ctx.wall.learn.stats();
  assert.equal(stats.requests, 25);
  assert.equal(stats.routes, 2);
});
