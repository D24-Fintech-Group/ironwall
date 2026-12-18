'use strict';

// Bounded counters: what happens when the tables are full is a security property, not a detail.

const test = require('node:test');
const assert = require('node:assert/strict');
const { WindowCounter, Gauge, AT_LIMIT } = require('../lib/ratelimit');

test('a flood of fresh keys cannot push an active key out of the counter', () => {
  const c = new WindowCounter(60000, 100);
  const now = 1000000;
  // One busy source, then the table is filled with keys seen once.
  for (let i = 0; i < 40; i++) c.add('attacker', now, 1);
  for (let i = 0; i < 400; i++) c.add('flood-' + i, now, 1);
  assert.ok(c.size <= 100, 'the table stays bounded: ' + c.size);
  assert.ok(c.peek('attacker', now) >= 40, 'the busy key survived the flood');
  assert.equal(c.hit('attacker', 40, now).allowed, false, 'and is still over its limit');
});

test('eviction gives up idle keys before busy ones', () => {
  const c = new WindowCounter(1000, 10);
  const t0 = 10000;
  c.add('idle', t0, 5);
  for (let i = 0; i < 9; i++) c.add('busy-' + i, t0, 50);
  // Two windows later the idle key carries no weight; the busy ones are refreshed.
  const t1 = t0 + 2000;
  for (let i = 0; i < 9; i++) c.add('busy-' + i, t1, 50);
  for (let i = 0; i < 20; i++) c.add('new-' + i, t1, 1);
  assert.equal(c.peek('idle', t1), 0, 'the idle key is gone');
  for (let i = 0; i < 9; i++) assert.equal(c.peek('busy-' + i, t1), 50, 'busy key ' + i + ' is intact');
});

test('a gauge that is full counts an unknown key as being at the limit', () => {
  const g = new Gauge(3);
  assert.equal(g.inc('a'), 1);
  assert.equal(g.inc('a'), 2);
  assert.equal(g.inc('b'), 1);
  assert.equal(g.inc('c'), 1);
  assert.equal(g.size, 3);
  // The table is full of live keys: a fourth address is not given a free pass.
  assert.equal(g.inc('d'), AT_LIMIT);
  assert.equal(g.get('d'), AT_LIMIT);
  assert.equal(g.size, 3, 'and nothing was evicted to make room for it');
  assert.ok(AT_LIMIT > 1000000, 'which is above any configured cap');
  // Releasing a key makes room again.
  g.dec('b');
  assert.equal(g.get('d'), 0);
  assert.equal(g.inc('d'), 1);
});

test('filling the gauge table does not defeat a per-key cap', () => {
  const g = new Gauge(50);
  const cap = 5;
  const over = (key) => g.inc(key) > cap;
  for (let i = 0; i < 50; i++) g.inc('filler-' + i); // the attacker rotates addresses to fill the table
  let refused = 0;
  for (let i = 0; i < 10; i++) if (over('attacker')) refused++;
  assert.equal(refused, 10, 'every connection from the untracked address counts as over the cap');
});

test('a gauge releases keys nothing has touched, and counts down to zero', () => {
  const g = new Gauge(2, 1000);
  const t0 = 500000;
  g.inc('leaked', t0); // never released
  g.inc('live', t0);
  assert.equal(g.inc('other', t0), AT_LIMIT, 'full, and both keys are recent');
  // An hour of silence later the stale entries are given up.
  const t1 = t0 + 3600000;
  assert.equal(g.inc('other', t1), 1);
  assert.equal(g.get('leaked'), 0);
  g.inc('other', t1);
  g.dec('other');
  g.dec('other');
  assert.equal(g.get('other'), 0);
  assert.equal(g.size, 0, 'a key at zero is not kept');
});

test('sweep drops idle entries from both tables', () => {
  const c = new WindowCounter(1000, 100);
  c.add('x', 1000, 3);
  c.sweep(1000 + 5000);
  assert.equal(c.size, 0);
  const g = new Gauge(100, 1000);
  g.inc('x', 1000);
  g.sweep(1000 + 5000);
  assert.equal(g.size, 0);
});
