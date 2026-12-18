'use strict';

// The contract every protection module in lib/modules/ is written against: when its hooks run,
// what a finding is allowed to do, how a signal becomes risk, and that a module that throws
// never takes a request down. Modules are registered through lib/core/list.js; this file
// registers its own and removes it again, so it is independent of what ships.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const list = require('../lib/core/list');
const ironwall = require('..');
const { listen, close, request, echo } = require('./helpers/http');

/** Register a module for one test and take it out again. */
async function withModule(def, options, run, handler) {
  list.push(def);
  const events = [];
  const wall = ironwall(Object.assign({ log: (e) => events.push(e) }, options));
  const server = http.createServer(handler || echo);
  wall.attach(server);
  const port = await listen(server);
  try {
    await run({ wall, port, events, reasons: () => events.map((e) => e.reason) });
  } finally {
    await close(server);
    wall.close();
    list.splice(list.indexOf(def), 1);
  }
}

test('a module sees every hook in order, and its api becomes wall.<name>', async () => {
  const seen = [];
  const def = {
    name: 'probe',
    rules: [{ id: 'probe.note', title: 'probe', certainty: 'app', weight: 1, category: 'test' }],
    configure(options) { return Object.assign({ mark: 'default' }, options); },
    create(guard, settings) {
      return {
        start(report) { seen.push('start'); report.add({ module: 'probe', level: 'ok', check: 'probe', detail: settings.mark }); },
        pre(ctx) { seen.push('pre:' + ctx.path); return null; },
        head() { seen.push('head'); return null; },
        body(ctx, data, kind) { seen.push('body:' + kind + ':' + (data && data.a)); return null; },
        response(ctx, res) { seen.push('response'); res.setHeader('x-probe', settings.mark); },
        done(ctx, status) { seen.push('done:' + status); },
        event(event) { seen.push('event:' + event.action); },
        sweep() { seen.push('sweep'); },
        api: { mark: () => settings.mark }
      };
    }
  };
  await withModule(def, { probe: { mark: 'configured' } }, async ({ wall, port }) => {
    assert.equal(wall.probe.mark(), 'configured', 'the module api is exposed under its name');
    assert.deepEqual(wall.report().findings.filter((f) => f.module === 'probe').map((f) => f.detail), ['configured']);
    const res = await request(port, { path: '/p', method: 'POST', body: { a: 1 } });
    assert.equal(res.status, 200);
    assert.equal(res.headers['x-probe'], 'configured', 'the response hook may set a header');
    await new Promise((r) => setTimeout(r, 20));
  });
  assert.equal(seen[0], 'start', 'startup checks run before traffic');
  const order = seen.filter((s) => s.startsWith('pre') || s === 'head' || s.startsWith('body') || s === 'response' || s.startsWith('done'));
  assert.deepEqual(order, ['pre:/p', 'head', 'body:json:1', 'response', 'done:200']);
});

test('certainty decides what a finding does: confirmed refuses, app only records', async () => {
  const def = {
    name: 'certainty',
    rules: [
      { id: 'certainty.sure', title: 'confirmed', certainty: 'confirmed', category: 'test', strikes: 0 },
      { id: 'certainty.unsure', title: 'needs the app', certainty: 'app', category: 'test' }
    ],
    create() {
      return {
        head(ctx) {
          if (ctx.path === '/sure') return { id: 'certainty.sure', detail: 'd' };
          if (ctx.path === '/unsure') return { id: 'certainty.unsure', detail: 'd' };
          return null;
        }
      };
    }
  };
  await withModule(def, {}, async ({ wall, port, events }) => {
    assert.equal(wall.policy.state('certainty.sure'), 'block');
    assert.equal(wall.policy.state('certainty.unsure'), 'learn');
    const blocked = await request(port, { path: '/sure' });
    assert.equal(blocked.status, 403);
    const allowed = await request(port, { path: '/unsure' });
    assert.equal(allowed.status, 200, 'a rule that needs knowledge of the app never refuses');
    assert.deepEqual(events.map((e) => e.action), ['block', 'monitor']);
    assert.deepEqual(events.map((e) => e.reason), ['certainty.sure', 'certainty.unsure']);
  });
});

test('a rule can be moved to another state at run time and by configuration', async () => {
  const def = {
    name: 'movable',
    rules: [{ id: 'movable.hit', title: 'hit', certainty: 'confirmed', category: 'test', strikes: 0 }],
    create() { return { head: (ctx) => (ctx.path === '/x' ? { id: 'movable.hit', detail: '' } : null) }; }
  };
  await withModule(def, { rules: { modes: { 'movable.hit': 'learn' } } }, async ({ port }) => {
    const res = await request(port, { path: '/x' });
    assert.equal(res.status, 200, 'configuration moved the rule to learn');
  });
  await withModule(def, {}, async ({ wall, port }) => {
    assert.equal((await request(port, { path: '/x' })).status, 403);
    assert.equal(wall.policy.move('movable.hit', 'learn', 'too noisy'), true);
    assert.equal((await request(port, { path: '/x' })).status, 200);
    wall.policy.restore('movable.hit');
    assert.equal((await request(port, { path: '/x' })).status, 403);
  });
});

test('signals add up to a risk score and the route tier decides what it means', async () => {
  const def = {
    name: 'risky',
    rules: [{ id: 'risky.signal', title: 'signal', certainty: 'app', weight: 40, category: 'test' }],
    // The rule is in learn, so each note counts for the learn cap of 20, not its declared 40.
    create(guard) {
      return {
        head(ctx) {
          const times = Number(ctx.query && ctx.query.replace('n=', '')) || 0;
          for (let i = 0; i < times; i++) guard.policy.note(ctx, 'risky.signal', 'n' + i);
          return null;
        }
      };
    }
  };
  await withModule(def, { routes: [{ path: '/critical', tier: 'critical' }, { path: '/open', tier: 'public' }] }, async ({ port }) => {
    assert.equal((await request(port, { path: '/open?n=2' })).status, 200, 'two signals are not enough on a public route');
    // Two signals leave 64 of the doubt: risk 36, over the critical guard line of 30.
    const guarded = await request(port, { path: '/critical?n=2' });
    assert.equal(guarded.status, 429, 'the same two signals on a critical route ask the client to wait');
    assert.ok(Number(guarded.headers['retry-after']) > 0, 'a guarded client is told how long to wait');
    // Five leave 33: risk 67, over the critical block line of 60 and under the public guard line of 70.
    assert.equal((await request(port, { path: '/critical?n=5' })).status, 403, 'a critical route refuses what it cannot doubt');
    assert.equal((await request(port, { path: '/open?n=5' })).status, 200, 'the same evidence on a public route still passes');
  });
});

test('a finding that only records never hides the checks that come after it', async () => {
  const def = {
    name: 'noisy',
    rules: [{ id: 'noisy.seen', title: 'seen', certainty: 'app', weight: 1, category: 'test' }],
    create() {
      return {
        pre: (ctx) => (ctx.path === '/x' ? { id: 'noisy.seen', detail: 'pre' } : null),
        head: (ctx) => (ctx.path === '/x' ? { id: 'noisy.seen', detail: 'head' } : null)
      };
    }
  };
  await withModule(def, {}, async ({ port, events }) => {
    // The learn-state finding in `pre` used to return from the head inspection, which skipped
    // the rate limits, the scanner checks and the whole rule engine behind it.
    const res = await request(port, { path: '/x?q=%27%20OR%201%3D1--%20' });
    assert.equal(res.status, 403, 'the query string is still scanned');
    assert.ok(events.some((e) => e.reason === 'noisy.seen' && e.action === 'monitor'), 'the recorded finding is still reported');
    assert.ok(events.some((e) => e.action === 'block' && e.reason.startsWith('sqli.')), 'the injection is what refused the request');
  });
});

test('every module sees a request, not only the first one with something to say', async () => {
  const seen = [];
  const make = (name) => ({
    name,
    rules: [{ id: name + '.note', title: 'note', certainty: 'app', weight: 1, category: 'test' }],
    create() { return { head: (ctx) => { seen.push(name); return ctx.path === '/x' ? { id: name + '.note', detail: '' } : null; } }; }
  });
  const first = make('alpha');
  const second = make('beta');
  list.push(first, second);
  const wall = ironwall({ log: false });
  const server = http.createServer(echo);
  wall.attach(server);
  const port = await listen(server);
  try {
    assert.equal((await request(port, { path: '/x' })).status, 200);
    assert.deepEqual(seen, ['alpha', 'beta'], 'a recorded finding does not stop the chain');
  } finally {
    await close(server);
    wall.close();
    list.splice(list.indexOf(first), 1);
    list.splice(list.indexOf(second), 1);
  }
});

test('a module that throws is reported and the request goes on', async () => {
  const def = {
    name: 'broken',
    rules: [],
    create() { return { head() { throw new Error('module bug'); } }; }
  };
  const faults = [];
  await withModule(def, {}, async ({ wall, port }) => {
    wall.on('fault', (f) => faults.push(f));
    wall.on('warning', () => {});
    const res = await request(port, { path: '/ok' });
    assert.equal(res.status, 200, 'a broken check never turns a visitor away');
    assert.ok(faults.length >= 1, 'the failure is reported');
    assert.equal(faults[0].where, 'module:broken');
  });
});

test('a module that throws on a critical route refuses instead of guessing', async () => {
  const def = {
    name: 'broken2',
    rules: [],
    create() { return { head() { throw new Error('module bug'); } }; }
  };
  await withModule(def, { routes: [{ path: '/money', tier: 'critical' }] }, async ({ wall, port }) => {
    wall.on('fault', () => {});
    wall.on('warning', () => {});
    assert.equal((await request(port, { path: '/money' })).status, 503);
    assert.equal((await request(port, { path: '/public' })).status, 200);
  });
});

test('a module is switched off by name and its rules disappear with it', async () => {
  const def = {
    name: 'offable',
    rules: [{ id: 'offable.hit', title: 'hit', certainty: 'confirmed', category: 'test', strikes: 0 }],
    create() { return { head: () => ({ id: 'offable.hit', detail: '' }) }; }
  };
  await withModule(def, { offable: false }, async ({ wall, port }) => {
    assert.equal((await request(port, { path: '/x' })).status, 200);
    assert.equal(wall.offable, undefined);
  });
});

test('configure() may refuse options, and the refusal names the option', async () => {
  const def = {
    name: 'picky',
    rules: [],
    configure(options) {
      if (options !== undefined && typeof options.n !== 'number') throw new TypeError('ironwall: picky.n must be a number');
      return { n: options === undefined ? 1 : options.n };
    },
    create() { return {}; }
  };
  list.push(def);
  try {
    assert.throws(() => ironwall({ picky: { n: 'x' }, log: false }), /picky\.n must be a number/);
    const wall = ironwall({ picky: { n: 2 }, log: false });
    wall.close();
  } finally {
    list.splice(list.indexOf(def), 1);
  }
});

test('every module that ships declares its rules and answers to its own option name', () => {
  const wall = ironwall({ log: false });
  const ids = new Set();
  try {
    const names = new Set(list.map((d) => d.name));
    for (const def of list) {
      assert.equal(typeof def.name, 'string', 'a module has a name');
      assert.equal(typeof def.create, 'function', def.name + ' has create()');
      for (const rule of def.rules || []) {
        assert.match(rule.id, /^[a-z][a-z0-9]{0,20}\.[a-z0-9-]{1,40}(\.\*)?$/, 'rule id ' + rule.id + ' is lower case and namespaced');
        assert.ok(!ids.has(rule.id), rule.id + ' is declared by two modules');
        ids.add(rule.id);
        assert.ok(['confirmed', 'strong', 'app'].includes(rule.certainty || 'confirmed'), rule.id + ' has a known certainty');
        assert.equal(typeof rule.title, 'string', rule.id + ' has a title for the report');
      }
    }
    assert.equal(names.size, list.length, 'module names are unique');
    const declared = wall.policy.rules();
    for (const def of list) {
      for (const rule of def.rules || []) {
        assert.ok(declared.some((d) => d.id === rule.id.toLowerCase()), rule.id + ' reaches the policy');
      }
    }
  } finally {
    wall.close();
  }
});
