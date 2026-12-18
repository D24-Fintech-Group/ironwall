'use strict';

// Rules in learn on live traffic: shadow evaluation, promotion by itself, learn-first for
// rules a deployment has not seen before, and demotion of rules that act against clients
// that look legitimate. Clocks are passed in (learn.now); nothing here waits.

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
const { listen, close, request, echo } = require('./helpers/http');

/** Other modules may be registered while these tests run; only this file's rules are asserted on. */
const mine = (ids) => ids.filter((id) => id.startsWith('demo.')).sort();
const ours = (events) => events.filter((e) => typeof e.rule === 'string' && e.rule.startsWith('demo.'));

test.after(() => { for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true }); });

const MINUTE = 60000;
const DAY = 86400000;

const RULES = [
  { id: 'demo.app', title: 'needs to know the application', certainty: 'app', weight: 5, category: 'test' },
  { id: 'demo.strong', title: 'strong, shipped in learn first', certainty: 'strong', state: 'learn', weight: 5, category: 'test' },
  { id: 'demo.confirmed', title: 'confirmed, shipped in learn first', certainty: 'confirmed', state: 'learn', weight: 5, category: 'test' },
  { id: 'demo.guarded', title: 'strong', certainty: 'strong', weight: 5, category: 'test' },
  { id: 'demo.blocked', title: 'confirmed, not a payload', certainty: 'confirmed', weight: 5, category: 'test' },
  { id: 'demo.payload', title: 'confirmed attack payload', certainty: 'confirmed', weight: 5, category: 'injection' }
];

/** A module whose rules fire when the request says so: "x-trip: strong" raises demo.strong. */
function demo(rules) {
  return {
    name: 'demo',
    rules: rules || RULES,
    create() {
      return { head(ctx) { const h = ctx.req.headers['x-trip']; return typeof h === 'string' ? { id: 'demo.' + h, detail: 'tripped' } : null; } };
    }
  };
}

async function start(t, options, mod) {
  const def = mod || demo();
  list.push(def);
  // Only this module and the demo rules: what other modules make of the traffic is their tests' business.
  const others = {};
  for (const m of list) if (m !== learn && m.name !== def.name) others[m.name] = false;
  const clock = { t: 1700000000000 };
  const events = [];
  const wall = ironwall(Object.assign(others, {
    log: (e) => events.push(e), trustProxy: 'loopback', rateLimit: false,
    identify: (req) => (req.headers['x-user'] ? { user: req.headers['x-user'] } : null)
  }, options, { learn: Object.assign({ now: () => clock.t }, options && options.learn && options.learn.dir ? null : { persist: false }, options && options.learn) }));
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
  /** One request from client number `n` (its own address and software), optionally signed in or tripping a rule. */
  const send = async (n, opts) => {
    const o = opts || {};
    const headers = { 'x-forwarded-for': '198.51.100.' + n, 'user-agent': 'client-' + n + '/1.0' };
    if (o.trip) headers['x-trip'] = o.trip;
    if (o.user) headers['x-user'] = o.user;
    const res = await request(port, { path: o.path || '/page', method: o.method, body: o.body, headers: Object.assign(headers, o.headers) });
    // the store hears about a request once its response has finished
    await new Promise((resolve) => setImmediate(resolve));
    return res;
  };
  const rule = (id) => wall.learn.stats().rules.find((r) => r.id === id);
  const inst = wall.guard.modules.instances.get('learn');
  return { wall, port, events, clock, send, rule, stop, inst, store: inst.store };
}

// Temporary directories go once every store of this file has been closed: a store that still has
// something to write would put its directory back.
const dirs = [];
function tmpdir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ironwall-learn-'));
  dirs.push(dir);
  return dir;
}

test('shadow first: a rule in learn is evaluated on live traffic, counted per client, and refuses nothing', async (t) => {
  const { wall, events, send, rule } = await start(t);
  for (const name of ['strong', 'confirmed', 'app']) assert.equal(wall.policy.state('demo.' + name), 'learn');
  assert.equal((await send(1, { trip: 'strong' })).status, 200);
  assert.equal((await send(1, { trip: 'strong' })).status, 200);
  assert.equal((await send(2, { trip: 'strong' })).status, 200);
  assert.equal((await send(3)).status, 200, 'real use passes');
  const r = rule('demo.strong');
  assert.deepEqual([r.hits, r.clients, r.legit, r.learning], [3, 2, 0, true]);
  const seen = events.filter((e) => e.reason === 'demo.strong');
  assert.equal(seen.length, 3);
  assert.ok(seen.every((e) => e.action === 'monitor' && e.state === 'learn'), 'reported, with its reason, and not acted on');
  // the same finding from a rule that enforces is stopped
  assert.equal((await send(4, { trip: 'blocked' })).status, 403);
});

test('promotion: a rule that watched long enough without touching a legitimate client moves itself, logged and reversible', async (t) => {
  const { wall, events, clock, send, rule } = await start(t, { learn: { promoteAfter: '7d', promoteRequests: 20 } });
  const promoted = [];
  wall.on('promote', (e) => { if (e.rule.startsWith('demo.')) promoted.push(e); });
  // an attacker trips both rules; ordinary clients use the application
  for (let i = 0; i < 3; i++) await send(66, { trip: 'strong' });
  await send(66, { trip: 'confirmed' });
  await send(1);
  await send(2);
  clock.t += 11 * MINUTE; // clients 1 and 2 are no longer new
  for (let i = 0; i < 12; i++) { await send(1); await send(2); }
  assert.ok(rule('demo.strong').requests >= 20);
  assert.deepEqual(mine(wall.learn.evaluate()), [], 'enough requests, but not yet seven days');
  assert.equal(wall.policy.state('demo.strong'), 'learn');
  clock.t += 7 * DAY;
  assert.deepEqual(mine(wall.learn.evaluate()), ['demo.confirmed', 'demo.strong']);
  assert.equal(wall.policy.state('demo.strong'), 'guard', 'strong goes to guard');
  assert.equal(wall.policy.state('demo.confirmed'), 'block', 'confirmed goes to block');
  assert.equal(wall.policy.state('demo.app'), 'learn', 'a rule that needs knowledge of the application waits for a decision');
  const logged = ours(events).filter((e) => e.action === 'promote');
  assert.deepEqual(logged.map((e) => [e.rule, e.from, e.to, e.automatic]).sort(), [['demo.confirmed', 'learn', 'block', true], ['demo.strong', 'learn', 'guard', true]]);
  assert.match(logged[0].reason, /watched \d+ requests over 7 days/);
  assert.equal(promoted.length, 2, 'and emitted');
  assert.equal(ours(wall.learn.stats().history).filter((h) => h.action === 'promote').length, 2);
  // it enforces now
  assert.equal((await send(66, { trip: 'confirmed' })).status, 403);
  const guarded = await send(67, { trip: 'strong' });
  assert.equal(guarded.status, 429);
  assert.ok(guarded.headers['retry-after'], 'a guarded client is told how long to wait');
  assert.equal((await send(3)).status, 200, 'real use passes');
  // the open decision for the rule only the team can switch on
  const ready = wall.learn.decisions().find((d) => d.id === 'rule.ready:demo.app');
  assert.ok(ready, 'demo.app is ready and waits for approval');
  assert.match(ready.suggestion, /rules\.modes\["demo\.app"\] = "guard"/);
  // reversible
  assert.equal(wall.learn.demote('demo.confirmed'), true);
  assert.equal(wall.policy.state('demo.confirmed'), 'learn', 'undoing a promotion puts the rule back in learn');
  assert.equal((await send(68, { trip: 'confirmed' })).status, 200);
  assert.deepEqual(ours(events).filter((e) => e.action === 'demote').map((e) => [e.rule, e.from, e.to]), [['demo.confirmed', 'block', 'learn']]);
  clock.t += 30 * DAY;
  assert.deepEqual(mine(wall.learn.evaluate()), [], 'a rule a person moved down is not promoted again by itself');
  assert.equal(wall.learn.promote('demo.confirmed'), true);
  assert.equal(wall.policy.state('demo.confirmed'), 'block');
});

test('promotion needs requests as well as time: seven quiet days promote nothing', async (t) => {
  const { wall, clock, send } = await start(t);
  await send(1);
  clock.t += 30 * DAY;
  assert.deepEqual(mine(wall.learn.evaluate()), [], 'the default asks for 5000 requests');
  assert.equal(wall.policy.state('demo.strong'), 'learn');
});

test('promotion counts by trust: requests from new anonymous clients do not hurry a rule out of learn', async (t) => {
  const { wall, clock, send, rule } = await start(t, { learn: { promoteAfter: 0, promoteRequests: 20 } });
  for (let n = 1; n <= 40; n++) await send(n); // forty clients nobody has seen before, one request each
  assert.ok(rule('demo.strong').requests < 5, 'forty new anonymous requests weigh four');
  clock.t += DAY;
  assert.deepEqual(mine(wall.learn.evaluate()), []);
});

test('a learning rule that would have stopped a signed-in user is held, and becomes a decision', async (t) => {
  const { wall, events, clock, send, rule } = await start(t, { learn: { promoteAfter: '1d', promoteRequests: 5 } });
  assert.equal((await send(1, { trip: 'strong', user: 'ada' })).status, 200);
  await send(66, { trip: 'confirmed' });
  for (let i = 0; i < 10; i++) await send(2, { user: 'grace' });
  clock.t += 2 * DAY;
  assert.deepEqual(mine(wall.learn.evaluate()), ['demo.confirmed'], 'only the rule that touched nobody legitimate');
  assert.equal(wall.policy.state('demo.strong'), 'learn');
  assert.equal(rule('demo.strong').legit, 1);
  assert.equal(events.filter((e) => e.action === 'hold' && e.rule === 'demo.strong').length, 1);
  const d = wall.learn.decisions().find((x) => x.id === 'rule.conflict:demo.strong');
  assert.ok(d);
  assert.deepEqual(d.answer, { rule: 'demo.strong', routes: ['GET /page'], mode: 'learn' });
  assert.deepEqual(wall.learn.proposal().routes['GET /page'], { rules: { modes: { 'demo.strong': 'learn' } } });
});

test('a learning rule is held by a client the application signed in, never by one that was merely answered normally', async (t) => {
  const { wall, clock, send, rule } = await start(t, { learn: { promoteAfter: '1d', promoteRequests: 5 } });
  await send(1);
  await send(1, { trip: 'strong' });
  await send(1);
  assert.equal(rule('demo.strong').legit, 0, 'a 200 before and after is something anybody can send');
  await send(1, { trip: 'strong', user: 'ada' });
  assert.equal(rule('demo.strong').legit, 1, 'the application says who this one is');
  // a client that also trips a sure rule does not look legitimate, signed in or not
  await send(3, { trip: 'blocked', user: 'grace' });
  await send(3, { trip: 'confirmed', user: 'grace' });
  assert.equal(rule('demo.confirmed').legit, 0);
  clock.t += 2 * DAY;
  for (let i = 0; i < 8; i++) await send(4, { user: 'grace' });
  assert.deepEqual(mine(wall.learn.evaluate()), ['demo.confirmed']);
});

test('upgrade safety: nothing is moved on a first start; a rule this deployment has not seen before starts in learn and is promoted like any other', async (t) => {
  const dir = tmpdir();
  const before = RULES.filter((r) => r.id !== 'demo.guarded' && r.id !== 'demo.payload');
  const first = await start(t, { learn: { dir } }, demo(before));
  assert.equal(first.wall.policy.state('demo.blocked'), 'block', 'first start: every rule is where its module declared it');
  assert.equal(ours(first.events).filter((e) => e.action === 'learn').length, 0);
  assert.equal((await first.send(1, { trip: 'blocked' })).status, 403);
  assert.equal(first.wall.learn.flush(), true);
  await first.stop();

  // the next version of the package declares two rules more
  const second = await start(t, { learn: { dir, promoteAfter: '7d', promoteRequests: 10 } }, demo(RULES));
  assert.equal(second.wall.learn.stats().loaded, true);
  assert.equal(second.wall.policy.state('demo.payload'), 'learn', 'new: it learns first');
  assert.equal(second.wall.policy.state('demo.guarded'), 'learn');
  assert.equal(second.wall.policy.state('demo.blocked'), 'block', 'known before: untouched');
  assert.deepEqual(ours(second.events).filter((e) => e.action === 'learn').map((e) => [e.rule, e.from, e.to]).sort(), [['demo.guarded', 'guard', 'learn'], ['demo.payload', 'block', 'learn']]);
  assert.equal((await second.send(1, { trip: 'payload' })).status, 200, 'an update never causes a surprise block');
  assert.equal((await second.send(1, { trip: 'blocked' })).status, 403);
  assert.equal(second.wall.learn.flush(), true);
  await second.stop();

  // a restart in between does not start the count again, and does not forget that the rule is learning
  const third = await start(t, { learn: { dir, promoteAfter: '7d', promoteRequests: 10 } }, demo(RULES));
  assert.equal(third.wall.policy.state('demo.payload'), 'learn');
  assert.equal(ours(third.events).filter((e) => e.action === 'learn').length, 0, 'not announced twice');
  for (let i = 0; i < 12; i++) await third.send(2, { user: 'ada' });
  third.clock.t += 8 * DAY;
  assert.deepEqual(mine(third.wall.learn.evaluate()), ['demo.confirmed', 'demo.guarded', 'demo.payload', 'demo.strong']);
  assert.equal(third.wall.policy.state('demo.payload'), 'block');
  assert.equal((await third.send(3, { trip: 'payload' })).status, 403);
  third.wall.learn.flush();
  await third.stop();

  // and a promotion is remembered
  const fourth = await start(t, { learn: { dir } }, demo(RULES));
  assert.equal(fourth.wall.policy.state('demo.payload'), 'block');
  assert.equal(fourth.wall.policy.state('demo.guarded'), 'guard');
});

test('upgrade safety: a rule whose state the options name is left to the options', async (t) => {
  const dir = tmpdir();
  const first = await start(t, { learn: { dir } }, demo(RULES.slice(0, 3)));
  first.wall.learn.flush();
  await first.stop();
  const second = await start(t, { learn: { dir }, rules: { modes: { 'demo.blocked': 'block' } } }, demo(RULES));
  assert.equal(second.wall.policy.state('demo.blocked'), 'block');
  assert.equal(second.wall.policy.state('demo.guarded'), 'learn');
  assert.equal(second.events.filter((e) => e.action === 'learn' && e.rule === 'demo.blocked').length, 0);
});

test('a family of rules ("demo.*") learns first and is promoted as one', async (t) => {
  const dir = tmpdir();
  const first = await start(t, { learn: { dir } }, demo([RULES[0]]));
  first.wall.learn.flush();
  await first.stop();
  const family = [RULES[0], { id: 'demo.*', title: 'everything else of the demo module', certainty: 'confirmed', weight: 5, category: 'test' }];
  const second = await start(t, { learn: { dir, promoteAfter: '1d', promoteRequests: 5 } }, demo(family));
  assert.equal(second.wall.policy.state('demo.anything'), 'learn');
  assert.equal((await second.send(1, { trip: 'anything' })).status, 200);
  assert.equal(second.rule('demo.*').hits, 1, 'counted under the family');
  for (let i = 0; i < 8; i++) await second.send(2, { user: 'ada' });
  second.clock.t += 2 * DAY;
  assert.deepEqual(mine(second.wall.learn.evaluate()), ['demo.*']);
  assert.equal((await second.send(3, { trip: 'anything' })).status, 403);
});

test('demotion: a guard rule that three signed-in clients got past and used the application normally comes down by itself, with an alert', async (t) => {
  const { wall, events, send, rule } = await start(t, { stepUp: () => true });
  const alerts = [];
  wall.on('demote', (e) => alerts.push(e));
  assert.equal(wall.policy.state('demo.guarded'), 'guard');
  assert.equal((await send(1, { trip: 'guarded', user: 'ada' })).status, 200, 'the application verified the user: the request goes on');
  assert.equal((await send(1, { trip: 'guarded', user: 'ada' })).status, 200);
  assert.equal((await send(2, { trip: 'guarded', user: 'grace' })).status, 200);
  assert.equal(rule('demo.guarded').witnesses, 2, 'the same client counts once');
  assert.equal(wall.policy.state('demo.guarded'), 'guard', 'two clients are not enough');
  assert.equal((await send(3, { trip: 'guarded', user: 'edsger' })).status, 200);
  assert.equal(wall.policy.state('demo.guarded'), 'learn', 'one state down');
  assert.equal(alerts.length, 1);
  assert.deepEqual([alerts[0].rule, alerts[0].from, alerts[0].to, alerts[0].automatic], ['demo.guarded', 'guard', 'learn', true]);
  assert.match(alerts[0].reason, /3 legitimate-looking clients within 24 h/);
  assert.equal(events.filter((e) => e.action === 'demote').length, 1, 'logged');
  assert.equal(events.filter((e) => e.action === 'warning' && /demo\.guarded was moved from guard to learn/.test(e.message)).length, 1, 'and the operator is warned');
  assert.ok(wall.learn.decisions().some((d) => d.id === 'rule.demoted:demo.guarded'), 'it is an open decision now');
  assert.equal(wall.learn.promote('demo.guarded'), true, 'and a person can put it back');
  assert.equal(wall.policy.state('demo.guarded'), 'guard');
});

test('demotion: a client the application signed in is a witness; an anonymous one that waits the guard out is not', async (t) => {
  const { wall, send, rule } = await start(t, { learn: { demoteAfter: 1 } });
  // an anonymous client the application has never answered: waiting does not make it legitimate
  assert.equal((await send(9, { trip: 'guarded' })).status, 429);
  for (const entry of wall.guard.challenge.waits.values()) entry.notBefore = 0; // the wait is over
  assert.equal((await send(9, { trip: 'guarded' })).status, 200);
  assert.equal(wall.policy.state('demo.guarded'), 'guard');
  assert.equal(rule('demo.guarded').witnesses, 0);
  // one that used the application before and then waits the guard out is still evidence anybody
  // can send: a 200 on an anonymous request costs one request, and three of them would retire the rule
  assert.equal((await send(1)).status, 200);
  assert.equal((await send(1, { trip: 'guarded' })).status, 429, 'the attack shape is stopped');
  for (const entry of wall.guard.challenge.waits.values()) entry.notBefore = 0;
  assert.equal((await send(1, { trip: 'guarded' })).status, 200, 'after the wait the client is through');
  assert.equal(wall.policy.state('demo.guarded'), 'guard', 'nothing the request itself carries counts');
  assert.equal(rule('demo.guarded').witnesses, 0);
  // the same from a client the application signed in
  assert.equal((await send(2, { trip: 'guarded', user: 'ada' })).status, 429);
  for (const entry of wall.guard.challenge.waits.values()) entry.notBefore = 0;
  assert.equal((await send(2, { trip: 'guarded', user: 'ada' })).status, 200);
  assert.equal(wall.policy.state('demo.guarded'), 'learn');
});

test('demotion: confirmed attack payloads are exempt until the operator reports them; other block rules come down on reports', async (t) => {
  const { wall, send, store, clock, rule } = await start(t);
  for (const n of ['a', 'b', 'c', 'd']) assert.equal(store.witness('demo.payload', 'u:client-' + n, clock.t, 'guard-pass'), false);
  assert.equal(wall.policy.state('demo.payload'), 'block', 'no automatic evidence weakens a confirmed payload rule');
  assert.equal(wall.learn.reportFalsePositive('demo.blocked').demoted, false);
  assert.equal(wall.learn.reportFalsePositive('demo.blocked').demoted, false);
  assert.equal((await send(1, { trip: 'blocked' })).status, 403);
  const third = wall.learn.reportFalsePositive('demo.blocked');
  assert.deepEqual([third.demoted, third.reports, third.state], [true, 3, 'guard']);
  assert.equal((await send(2, { trip: 'blocked' })).status, 429, 'block came down to guard: a real client now has a way through');
  for (let i = 0; i < 3; i++) wall.learn.reportFalsePositive('demo.payload');
  assert.equal(wall.policy.state('demo.payload'), 'guard', 'the operator can report a payload rule');
  assert.equal(rule('demo.payload').reports, 3);
  // reports older than the window do not add up
  for (let i = 0; i < 2; i++) wall.learn.reportFalsePositive('demo.guarded');
  clock.t += 2 * DAY;
  assert.equal(wall.learn.reportFalsePositive('demo.guarded').demoted, false);
  assert.equal(wall.policy.state('demo.guarded'), 'guard');
});

test('demotion: an address unbanned by hand counts for the rule that blocked it, and learn.demoteAfter: false switches the automatism off', async (t) => {
  const { wall, send, rule } = await start(t, { learn: { demoteAfter: 1 } });
  assert.equal((await send(7, { trip: 'blocked' })).status, 403);
  wall.ban('198.51.100.7', 60000, 'support test');
  assert.equal(wall.unban('198.51.100.7'), true);
  assert.equal(wall.policy.state('demo.blocked'), 'guard');
  assert.equal(rule('demo.blocked').status, 'demoted');

  const off = await start(t, { stepUp: () => true, learn: { demoteAfter: false } });
  for (let n = 1; n <= 5; n++) await off.send(n, { trip: 'guarded', user: 'user-' + n });
  assert.equal(off.wall.policy.state('demo.guarded'), 'guard');
});

test('the emergency monitor-only switch is not mistaken for rules being in learn', async (t) => {
  const { wall, send, rule, clock } = await start(t, { learn: { promoteAfter: 0, promoteRequests: 0 } });
  wall.policy.monitorOnly(Date.now() + 60000);
  assert.equal((await send(1, { trip: 'blocked' })).status, 200, 'everything only reports');
  assert.equal(rule('demo.blocked') === undefined || rule('demo.blocked').hits === 0, true, 'not counted as a shadow hit');
  clock.t += DAY;
  wall.learn.evaluate();
  wall.policy.monitorOnly(0);
  assert.equal(wall.policy.state('demo.blocked'), 'block');
});

test('learned schema: a settled route reports a field its real clients never sent; it enforces only when a person says so', async (t) => {
  const { wall, events, clock, send, rule, inst } = await start(t, { learn: { promoteAfter: '7d', routeRequests: 20 } });
  const profile = (n, body, user) => send(n, { path: '/profile', method: 'POST', body, user });
  for (let i = 0; i < 30; i++) await profile(1 + (i % 4), { name: 'Ada', bio: 'Mathematician' }, 'user-' + (i % 4));
  assert.equal((await profile(66, { name: 'x', isAdmin: true })).status, 200);
  assert.equal(events.filter((e) => e.reason === 'learn.unknown-field').length, 0, 'while the route is still being learned nothing is compared');
  clock.t += 8 * DAY;
  await profile(1, { name: 'Ada', bio: 'Mathematician' }, 'user-1');
  assert.equal(inst.api.routes().find((r) => r.key === 'POST /profile').state, 'enforcing', 'the shape has settled');

  // the attack: a field the application never asked for
  assert.equal((await profile(67, { name: 'x', isAdmin: true })).status, 200, 'in learn it is reported, not refused');
  const seen = events.filter((e) => e.reason === 'learn.unknown-field');
  assert.deepEqual(seen.map((e) => [e.action, e.state, e.detail]), [['monitor', 'learn', 'isAdmin']]);
  assert.equal(rule('learn.unknown-field').hits, 1);
  // real use passes without a word
  assert.equal((await profile(2, { name: 'Grace', bio: 'Admiral' }, 'user-2')).status, 200);
  assert.equal(events.filter((e) => e.reason === 'learn.unknown-field').length, 1);
  // thirty anonymous newcomers cannot teach the route their field
  for (let n = 100; n < 130; n++) await profile(n, { name: 'x', isAdmin: true });
  const before = events.filter((e) => e.reason === 'learn.unknown-field').length;
  assert.equal((await profile(131, { name: 'x', isAdmin: true })).status, 200);
  assert.equal(events.filter((e) => e.reason === 'learn.unknown-field').length, before + 1, 'it is still not part of the shape');
  assert.equal(rule('learn.unknown-field').legit, 0);

  // a rule that needs knowledge of the application: time and traffic alone never switch it on
  clock.t += 30 * DAY;
  assert.equal(wall.learn.evaluate().includes('learn.unknown-field'), false);
  assert.equal(wall.policy.state('learn.unknown-field'), 'learn');
  // the team does
  assert.equal(wall.learn.promote('learn.unknown-field'), true);
  assert.equal(wall.policy.state('learn.unknown-field'), 'guard');
  const stopped = await profile(140, { name: 'x', isAdmin: true });
  assert.equal(stopped.status, 429, 'the unknown field now meets a check');
  assert.equal((await profile(3, { name: 'Edsger', bio: 'Programmer' }, 'user-3')).status, 200, 'the known shape passes');
  assert.equal((await send(3, { path: '/profile', method: 'POST', user: 'user-3', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'name=Edsger&bio=Programmer' })).status, 200, 'as a form too');
  assert.equal((await send(141, { path: '/profile', method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'name=x&role=admin' })).status, 429);
});
