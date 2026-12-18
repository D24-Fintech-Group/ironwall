'use strict';

// The paranoid sensitivity exists to catch weak evidence: payloads too short or too plain to be
// distinguished from prose by shape alone. These tests pin what that tier buys, what it must not
// cost, and that none of its patterns can be driven into catastrophic backtracking.

const test = require('node:test');
const assert = require('node:assert/strict');
const { Engine } = require('../lib/engine');
const { normalize } = require('../lib/normalize');
const { LOC } = require('../lib/loc');
const { adversarialInputs } = require('./helpers/adversarial');

const balanced = new Engine({ level: 1 });
const strict = new Engine({ level: 2 });
const paranoid = new Engine({ level: 3 });
const LEVEL3 = Engine.BUILTIN.filter((r) => r.l === 3);
const score = (engine, value, loc) => engine.scan(value, loc === undefined ? LOC.QUERY : loc, false, null, null);

// The misses recorded in docs/TEST-RESULTS.md, plus the shapes the same tier was added for.
// [payload, location]
const PARANOID_ONLY = [
  // short command injection
  [';id', LOC.QUERY],
  ['|id', LOC.QUERY],
  ['&&dir', LOC.QUERY],
  ['`sleep 5`', LOC.QUERY],
  [';curl ', LOC.QUERY],
  ['|nc ', LOC.QUERY],
  ['||ping -c', LOC.BODY],
  ['; whoami', LOC.BODY],
  ['|| uname', LOC.QUERY],
  // arithmetic and empty-string SQL tautologies
  ['1 OR 2+2=4', LOC.QUERY],
  ['-1 OR 3*2*1=6', LOC.BODY],
  ["'=''or'", LOC.QUERY],
  ["' or ''-'", LOC.QUERY],
  ["1' AND MAKE_SET(1=1,1)--", LOC.QUERY],
  ['1 AND ELT(1,1)', LOC.QUERY],
  // hosts and paths
  ['\\\\evil.example\\share\\x', LOC.QUERY],
  ['http://[0:0:0:0:0:ffff:127.0.0.1]/', LOC.QUERY],
  ['http://017700000001/admin', LOC.QUERY],
  ['http://127.0.0.1./', LOC.QUERY],
  ['http://evil.example@192.168.0.1/', LOC.QUERY],
  ['..', LOC.FILE],
  // LDAP
  ['admin*)((|userPassword=*)', LOC.QUERY],
  ['*)(uid=*', LOC.BODY],
  // XSS without angle brackets
  [' srcdoc=x', LOC.QUERY],
  ['" formaction=/x', LOC.QUERY],
  ["window['al'+'ert'](1)", LOC.BODY],
  ['data:application/x-foo;base64,YWxlcnQoMSk7YWxlcnQoMSk7', LOC.BODY],
  // SSTI short forms
  ['<%=7*7', LOC.QUERY],
  ['{{lipsum()}}', LOC.QUERY],
  ['${foo.bar()}', LOC.BODY],
  // NoSQL beyond [$ne]
  ['a.$where=1', LOC.QUERY],
  ['$regex=', LOC.BODY],
  // header smuggling and Python
  ['GET /admin HTTP/1.1', LOC.QUERY],
  ['Transfer-Encoding: chunked', LOC.QUERY],
  ['os.system("id")', LOC.BODY],
  ['x.prototype.isAdmin=true', LOC.BODY]
];

// Values a person could plausibly send. None of them may gain a single point from the level-3 tier.
const BENIGN = [
  ['name;id;email', LOC.QUERY],
  ['first; last', LOC.BODY],
  ['sort by name; filter by date', LOC.BODY],
  ['source code; exec summary', LOC.BODY],
  ['kill time; touch base; mount everest', LOC.BODY],
  ['cat file.txt | grep foo', LOC.BODY],
  ['ps aux | grep node', LOC.BODY],
  ['npm install && npm test', LOC.BODY],
  ["git add . && git commit -m 'fix: typo' && git push", LOC.BODY],
  ['AT&T | Verizon', LOC.BODY],
  ['5 > 3 | 2 < 4', LOC.BODY],
  ['2 and 2 = 4', LOC.QUERY],
  ['The sum of 1+1=2 and 2*2=4', LOC.BODY],
  ['Why not 1 or 2 = good?', LOC.BODY],
  ["''", LOC.QUERY],
  ['""', LOC.QUERY],
  ["'big' or 'small' sizes available", LOC.BODY],
  ['count(items) should be 5', LOC.BODY],
  ['cast (film) and crew', LOC.BODY],
  ['left (see below) and right (password required)', LOC.BODY],
  ['\\\\server\\share\\folder', LOC.QUERY],
  ['C:\\Users\\John\\Documents\\file.txt', LOC.QUERY],
  ['https://user:pass@example.com/', LOC.QUERY],
  ['http://localhost:3000/callback', LOC.QUERY],
  ['{{name}}', LOC.BODY],
  ['Hello {{user.firstName}}!', LOC.BODY],
  ['Total: ${total} USD', LOC.BODY],
  ['#{tag}', LOC.BODY],
  ['$(document).ready()', LOC.BODY],
  ['data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ', LOC.BODY],
  ['JavaScript: The Good Parts', LOC.BODY],
  ['prototype of the device', LOC.BODY],
  ['python os.system vs subprocess', LOC.BODY],
  ['The docs say to call exec() but I only see run().', LOC.BODY],
  ['x = (a + b) * (c - d) / 2', LOC.BODY],
  ['=SUM(A1:A10)/COUNT(A1:A10)', LOC.BODY],
  ['@name $schema', LOC.NAME],
  ['filter.status', LOC.NAME],
  ['report final (2).pdf', LOC.FILE],
  ['my.file.name.tar.gz', LOC.FILE],
  ['application/json; charset=utf-8', LOC.HEADER],
  ['text/html,application/xhtml+xml;q=0.9,*/*;q=0.8', LOC.HEADER],
  ['en-US,en;q=0.9,ar;q=0.8', LOC.HEADER],
  ['SERVERID=app-3|Z2FtZQ|Z2FtZQ', LOC.COOKIE],
  ['ab_test=variant_b%3Bexp%3D42', LOC.COOKIE]
];

test('the paranoid tier is a real rule set, not just a lower threshold', () => {
  assert.ok(LEVEL3.length >= 20, 'only ' + LEVEL3.length + ' rules declare l: 3');
  assert.ok(paranoid.rules.length > strict.rules.length);
  for (const r of LEVEL3) {
    // Weak evidence: a level-3 rule may never reach the strict threshold on its own.
    assert.ok(r.s <= 3, r.id + ' scores ' + r.s + ', too much for weak evidence');
    assert.ok((r.lits && r.lits.length > 0) || r.flag !== undefined, r.id + ' has no prefilter');
    assert.ok(!r.re.global && !r.re.sticky, r.id);
  }
});

test('the payloads that got through strict are refused at paranoid', () => {
  const missed = [];
  for (const [value, loc] of PARANOID_ONLY) {
    if (score(paranoid, value, loc) < 3) missed.push(JSON.stringify(value));
  }
  assert.deepEqual(missed, []);
});

test('those same payloads are weak evidence, not grounds to block at balanced', () => {
  // A payload that only the weak tier recognises must still pass at balanced, where the
  // threshold is 5: several weak signals may add up, but no single one carries a request.
  const wrong = [];
  for (const [value, loc] of PARANOID_ONLY) {
    const matches = [];
    paranoid.scan(value, loc, false, matches, null);
    const weak = matches.filter((m) => LEVEL3.some((r) => r.id === m.id));
    if (weak.some((m) => m.score > 3)) wrong.push(JSON.stringify(value) + ': weak rule scoring above 3');
    if (score(strict, value, loc) === 0 && score(balanced, value, loc) >= 5) wrong.push(JSON.stringify(value) + ': blocked at balanced');
  }
  assert.deepEqual(wrong, []);
  assert.equal(score(balanced, ';id'), 0);
  assert.equal(score(balanced, '1 OR 2+2=4'), 0);
  assert.equal(score(balanced, "'=''or'"), 0);
  assert.equal(score(balanced, 'admin*)((|userPassword=*)'), 0);
});

test('no level-3 rule fires on ordinary values', () => {
  const fired = [];
  for (const [value, loc] of BENIGN) {
    const before = [];
    const after = [];
    strict.scan(value, loc, false, before, null);
    paranoid.scan(value, loc, false, after, null);
    const extra = after.filter((m) => !before.some((b) => b.id === m.id));
    if (extra.length) fired.push(JSON.stringify(value) + ' <- ' + extra.map((m) => m.id).join(','));
  }
  assert.deepEqual(fired, []);
});

test('level-3 rules keep away from the places their shape is normal', () => {
  const byId = new Map(paranoid.rules.map((r) => [r.id, r]));
  // A semicolon-separated list is how header and cookie values are written.
  for (const id of ['cmdi.chain-short', 'cmdi.chain-bare']) {
    assert.equal(byId.get(id).w & LOC.COOKIE, 0, id + ' must not run on cookies');
  }
  // "../" is a relative path in a body, and only a traversal attempt in a file name or key.
  assert.equal(byId.get('trav.dotdot-only').w & (LOC.BODY | LOC.QUERY), 0);
  // Mongo operators are not something a header carries.
  assert.equal(byId.get('nosql.operator-value').w & (LOC.HEADER | LOC.COOKIE), 0);
});

test('no level-3 rule is slow on adversarial input', () => {
  const SIZE = 20000;
  const LIMIT_MS = 250;
  const cache = new Map();
  const norm = (input) => {
    let v = cache.get(input);
    if (v === undefined) { v = normalize(input, false); cache.set(input, v); if (cache.size > 1500) cache.clear(); }
    return v;
  };
  const time = (fn) => { const t = process.hrtime.bigint(); fn(); return Number(process.hrtime.bigint() - t) / 1e6; };
  const slow = [];
  for (const r of paranoid.rules) {
    if (!LEVEL3.some((x) => x.id === r.id)) continue;
    for (const [name, input] of adversarialInputs(r, SIZE)) {
      const nv = norm(input);
      const subjects = [r.v === 'norm' ? nv.norm : r.v === 'd1' ? nv.d1 : r.v === 'raw' ? nv.rawd : r.v === 'jn' ? nv.jn : nv.nows];
      if (r.sql && nv.sql) subjects.push(nv.sql);
      for (const s of subjects) {
        const ms = time(() => r.re.exec(s));
        if (ms > LIMIT_MS) slow.push(r.id + ' ' + ms.toFixed(0) + ' ms on ' + name);
      }
    }
  }
  assert.deepEqual(slow, []);
});
