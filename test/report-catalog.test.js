'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const list = require('../lib/core/list');
const mod = require('../lib/modules/report');
if (!list.includes(mod)) list.push(mod);
const ironwall = require('..');
const { CATALOG, PROTECTIONS, lookup, protectionOf } = require('../lib/core/catalog');
const { start } = require('./helpers/app');
const { request } = require('./helpers/http');

const ROOT = path.join(__dirname, '..');
// The checks that were in the package before protection modules: what the catalogue speaks for.
const SOURCES = [
  'lib/guard.js', 'lib/protocol.js', 'lib/body.js', 'lib/response.js', 'lib/csrf.js', 'lib/scanner.js', 'lib/multipart.js', 'lib/graphql.js',
  'lib/server.js', 'lib/core/modules.js', 'lib/rasp/sql.js', 'lib/rasp/nosql.js', 'lib/rasp/shell.js', 'lib/rasp/path.js', 'lib/rasp/outbound.js'
];
for (const dir of ['lib/rules', 'lib/llm', 'lib/adapters']) {
  for (const f of fs.readdirSync(path.join(ROOT, dir))) if (f.endsWith('.js')) SOURCES.push(dir + '/' + f);
}

const ID = "([a-z][a-z0-9]*\\.[a-z0-9][a-z0-9-]*)";
// Every way the code writes down the id of a finding.
const WRITTEN = [
  new RegExp("\\bid: '" + ID + "'", 'g'),
  new RegExp("\\breason: '" + ID + "'", 'g'),
  new RegExp("\\b(?:violation|v|fail|hit|refuse|blocked|blockError|IronwallError|_sinkViolation|_processEvent)\\('" + ID + "'", 'g'),
  new RegExp("\\breturn '" + ID + "'", 'g'),
  new RegExp("\\? '" + ID + "'", 'g'),
  new RegExp("\\bids\\.push\\('" + ID + "'\\)", 'g'),
  new RegExp("\\bid = '" + ID + "'", 'g'),
  new RegExp("[sS]trike\\([^()]{0,60}, '" + ID + "'\\)", 'g'),
  new RegExp("\\['" + ID + "', \\d", 'g'),
  new RegExp("'((?:llm|tool)\\.[a-z0-9-]+)'", 'g')
];
// Ids put together at run time: 'risk.' + action.
const BUILT = [/\bid: '([a-z][a-z0-9]*)\.' \+/g, /\bv\('([a-z][a-z0-9]*)\.' \+/g];

function collect() {
  const ids = new Map();
  for (const file of SOURCES) {
    const src = fs.readFileSync(path.join(ROOT, file), 'utf8');
    for (const re of WRITTEN) for (const m of src.matchAll(re)) if (!ids.has(m[1])) ids.set(m[1], file);
    for (const re of BUILT) for (const m of src.matchAll(re)) if (!ids.has(m[1] + '.*')) ids.set(m[1] + '.*', file);
  }
  return ids;
}

const family = (id) => id.slice(0, id.indexOf('.'));

test('every id the long-standing checks can return has a declared family', () => {
  const ids = collect();
  // The collector itself: it must find the ids of every kind of source, or the test proves nothing.
  assert.ok(ids.size > 300, 'only ' + ids.size + ' ids found');
  for (const sentinel of ['sqli.union-select', 'protocol.smuggling-cl-te', 'body.too-large', 'csrf.cross-site', 'scanner.dotfile', 'redirect.evasive-target',
    'multipart.truncated', 'graphql.too-deep', 'http2.reset-flood', 'sqli.query', 'ssrf.private-address', 'path.traversal', 'cmdi.argument',
    'llm.instruction-override', 'tool.unknown', 'probe.not-found-flood', 'field.name-too-long', 'risk.*', 'guard.check-failed', 'rate.limit']) {
    assert.ok(ids.has(sentinel), 'the collector no longer finds ' + sentinel);
  }
  const wall = ironwall({ log: false });
  try {
    const declared = wall.guard.policy.list();
    const families = new Set(declared.map((d) => family(d.id)));
    const missing = [];
    for (const [id, file] of ids) {
      if (!families.has(family(id))) missing.push(id + ' (' + file + ')');
    }
    assert.deepEqual(missing, [], 'ids with no entry in lib/core/catalog.js');
    // Each one resolves to a protection a report can file it under.
    for (const id of ids.keys()) {
      const d = wall.guard.policy.describe(id.endsWith('.*') ? id.slice(0, -1) + 'x' : id);
      if (d !== null && d.module !== 'core') continue;
      assert.notEqual(protectionOf(id), '', id + ' belongs to no protection');
    }
  } finally { wall.close(); }
});

test('no catalogue entry is dead: the code returns ids of every family it lists', () => {
  const seen = new Set(Array.from(collect().keys()).map(family));
  for (const e of CATALOG) assert.ok(seen.has(family(e.id)), 'no source returns ' + e.id);
});

test('each entry says what it is, what it serves and how sure it is', () => {
  const groups = new Set(PROTECTIONS.map((p) => p.name));
  const ids = new Set();
  for (const e of CATALOG) {
    assert.match(e.id, /^[a-z][a-z0-9]*\.(?:\*|[a-z0-9-]+)$/);
    assert.ok(!ids.has(e.id), 'declared twice: ' + e.id);
    ids.add(e.id);
    assert.ok(typeof e.title === 'string' && e.title.length > 10, e.id + ' title');
    assert.ok(Array.isArray(e.spec) && e.spec.length > 0, e.id + ' spec rows');
    for (const row of e.spec) assert.match(row, /^[A-Z]{2,7}-\d{2}$/, e.id + ' spec row ' + row);
    assert.equal(e.certainty, 'confirmed', e.id);
    assert.ok(typeof e.weight === 'number' && e.weight > 0 && e.weight <= 100, e.id + ' weight');
    assert.ok(typeof e.category === 'string' && e.category.length > 0, e.id + ' category');
    assert.ok(groups.has(e.protection), e.id + ' protection ' + e.protection);
  }
  assert.equal(lookup('sqli.union-select').id, 'sqli.*');
  assert.equal(lookup('nothing.here'), null);
});

test('the firewall knows the catalogue: rules are listed with their title and block', () => {
  const wall = ironwall({ log: false });
  try {
    const rules = wall.policy.rules();
    const sqli = rules.find((r) => r.id === 'sqli.*');
    assert.ok(sqli, 'sqli.* is declared');
    assert.equal(sqli.module, 'core');
    assert.equal(sqli.state, 'block');
    assert.ok(sqli.spec.includes('INJ-02'));
    for (const e of CATALOG) assert.equal(wall.policy.state(e.id.replace('*', 'anything')), 'block', e.id);
    // The guard's own rule for accumulated risk keeps its state: the catalogue does not touch it.
    assert.equal(wall.policy.state('risk.guard'), 'guard');
  } finally { wall.close(); }
});

test('an attack is refused under a catalogued name, ordinary requests pass, and the family can be moved to learn', async () => {
  const app = await start();
  const learning = await start({ rules: { modes: { 'sqli.*': 'learn' } } });
  try {
    const attack = '/items?id=' + encodeURIComponent("1' UNION SELECT username, password FROM users--");
    const refused = await request(app.port, { path: attack });
    assert.equal(refused.status, 403);
    const event = app.events.find((e) => e.action === 'block');
    assert.ok(event, 'a block event was logged');
    assert.equal(lookup(event.reason).id, 'sqli.*');
    assert.equal((await request(app.port, { path: '/items?id=42&sort=name' })).status, 200);
    assert.equal((await request(app.port, { path: '/search?q=' + encodeURIComponent("O'Brien and sons") })).status, 200);

    assert.equal((await request(learning.port, { path: attack })).status, 200, 'a family in learn records and lets the request through');
    assert.ok(learning.events.some((e) => e.action === 'monitor' && e.reason.startsWith('sqli.')));
  } finally { await app.stop(); await learning.stop(); }
});
