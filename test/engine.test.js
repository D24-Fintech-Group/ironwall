'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { Engine, validateRule } = require('../lib/engine');
const { normalize, decodePath, F_NUL, F_OVERLONG, F_CRLF, F_MULTI } = require('../lib/normalize');
const { Matcher } = require('../lib/ac');
const { LOC, LOC_NAMES } = require('../lib/loc');
const { load } = require('./helpers/corpus');

const strict = new Engine({ level: 2 });
const balanced = new Engine({ level: 1 });
const score = (engine, value, loc) => engine.scan(value, loc || LOC.QUERY, false, null, null);

test('normalisation undoes the usual layers of encoding', () => {
  assert.equal(normalize('%3Cscript%3E', false).norm, '<script>');
  assert.equal(normalize('%253Cscript%253E', false).norm, '<script>');
  assert.equal(normalize('&lt;script&gt;', false).norm, '<script>');
  assert.equal(normalize('&#x3c;script&#62;', false).norm, '<script>');
  assert.equal(normalize('\\u003cscript\\x3e', false).norm, '<script>');
  assert.equal(normalize('%u003cscript%u003e', false).norm, '<script>');
  assert.equal(normalize('SeLeCt', false).norm, 'select');
  assert.equal(normalize('a  \t\n b', false).norm, 'a b');
  assert.equal(normalize('un\u200bion', false).norm, 'union');
  assert.equal(normalize('\uff53\uff45\uff4c\uff45\uff43\uff54', false).norm, 'select'); // full-width letters
  assert.equal(normalize('1\u2019 or 1=1', false).norm, "1' or 1=1");                     // typographic quote
  assert.equal(normalize('a+b', true).norm, 'a b');
  assert.equal(normalize('a+b', false).norm, 'a+b');
});

test('normalisation flags what legitimate clients never send', () => {
  assert.ok(normalize('a%00b', false).flags & F_NUL);
  assert.ok(normalize('%c0%ae%c0%ae/', false).flags & F_OVERLONG);
  assert.ok(normalize('a%0d%0ab', false).flags & F_CRLF);
  assert.ok(normalize('%25252e', false).flags & F_MULTI);
  assert.equal(normalize('plain text', false).flags, 0);
});

test('overlong UTF-8 is repaired so that the hidden character is visible', () => {
  assert.equal(normalize('%c0%ae%c0%ae%c0%af', false).norm, '../');
  assert.equal(decodePath('/a/%2e%2e/b').path, '/a/../b');
  assert.equal(decodePath('/a/%252e%252e/b').path, '/a/../b');
});

test('the lazy SQL variant treats comments as the whitespace they are to a database', () => {
  const n = normalize('1/**/UNION/*x*/SELECT/**/1', false);
  assert.equal(n.sql.replace(/\s+/g, ' '), '1 union select 1');
  assert.equal(normalize('no comments here', false).sql, null);
  assert.ok(score(strict, '1/**/UNION/**/SELECT/**/password/**/FROM/**/users') >= 4);
});

test('multi-pattern matcher finds every literal in one pass', () => {
  const m = new Matcher([{ lit: 'he', id: 0 }, { lit: 'she', id: 1 }, { lit: 'his', id: 2 }, { lit: 'hers', id: 3 }]);
  const mark = new Uint8Array(4);
  const list = [];
  m.scan('ushers', mark, list);
  assert.deepEqual(list.sort(), [0, 1, 3]);
});

test('every built-in rule is well-formed', () => {
  const ids = new Set();
  for (const r of Engine.BUILTIN) {
    validateRule(r);
    assert.ok(!ids.has(r.id), 'duplicate id ' + r.id);
    ids.add(r.id);
    assert.ok(typeof r.d === 'string' && r.d.length > 3, r.id + ' needs a description');
    assert.ok(!r.re.global && !r.re.sticky, r.id);
  }
  assert.ok(ids.size >= 130);
});

test('rule sets by sensitivity', () => {
  const paranoid = new Engine({ level: 3 });
  assert.ok(balanced.rules.length < strict.rules.length);
  assert.ok(strict.rules.length < paranoid.rules.length);
  // Every level-3 rule is weak evidence: on its own it never reaches the strict threshold.
  const extra = paranoid.rules.filter((r) => !strict.rules.some((s) => s.id === r.id));
  assert.ok(extra.length >= 20, extra.length + ' level-3 rules');
  assert.deepEqual(extra.filter((r) => r.s > 3).map((r) => r.id), []);
});

test('attack corpus: every payload is blocked at strict sensitivity', () => {
  const items = load('attacks.txt');
  assert.ok(items.length > 350);
  const missed = [];
  let total = 0;
  for (const item of items) {
    for (const loc of item.locs) {
      total++;
      if (score(strict, item.value, loc) < 4) missed.push(item.line + ' [' + LOC_NAMES[loc] + '] ' + JSON.stringify(item.value));
    }
  }
  assert.deepEqual(missed, [], missed.length + ' of ' + total + ' missed');
});

test('benign corpus: nothing is blocked at strict or balanced sensitivity', () => {
  const items = load('benign.txt');
  assert.ok(items.length > 450);
  for (const [engine, threshold, name] of [[strict, 4, 'strict'], [balanced, 5, 'balanced']]) {
    const wrong = [];
    for (const item of items) {
      for (const loc of item.locs) {
        const out = [];
        const s = engine.scan(item.value, loc, false, out, null);
        if (s >= threshold) wrong.push(item.line + ' [' + LOC_NAMES[loc] + '] ' + JSON.stringify(item.value) + ' -> ' + out.map((m) => m.id).join(','));
      }
    }
    assert.deepEqual(wrong, [], name);
  }
});

test('a payload is found wherever it sits in a long value', () => {
  const payload = "' UNION SELECT username, password FROM users--";
  const { CHUNK, OVERLAP } = Engine;
  for (const offset of [0, 100, CHUNK - OVERLAP - 5, CHUNK - OVERLAP, CHUNK - 60, CHUNK - 10, CHUNK, CHUNK + 5, 2 * CHUNK - OVERLAP - 20, 3 * CHUNK + 777]) {
    const value = 'lorem ipsum '.repeat(Math.ceil(offset / 12)).slice(0, offset) + payload + ' dolor sit amet '.repeat(3000);
    assert.ok(score(strict, value) >= 4, 'offset ' + offset);
  }
  assert.equal(score(strict, 'lorem ipsum dolor sit amet, consectetur adipiscing elit. '.repeat(20000)), 0);
});

test('rules can be disabled by id, by category and by prefix', () => {
  const sqli = "1' OR '1'='1";
  assert.ok(score(strict, sqli) >= 4);
  assert.equal(score(new Engine({ level: 2, disable: ['sqli'] }), sqli), 0);
  assert.equal(score(new Engine({ level: 2, disable: ['sqli.*'] }), sqli), 0);
  const one = new Engine({ level: 2, disable: ['sqli.quote-bool'] });
  assert.ok(score(one, sqli) < score(strict, sqli));
  assert.equal(strict.scan(sqli, LOC.QUERY, false, null, new Set(['sqli'])), 0);
});

test('custom rules are loaded and validated', () => {
  const e = new Engine({ level: 2, extraRules: [{ id: 'custom.internal-token', s: 5, lits: ['acme-internal-'], re: /acme-internal-[a-z0-9]{8}/, d: 'internal token format' }] });
  assert.equal(score(e, 'x acme-internal-abcd1234 y'), 5);
  assert.throws(() => new Engine({ extraRules: [{ id: 'Bad Id', s: 5, lits: ['x'], re: /x/ }] }), /category\.name/);
  assert.throws(() => new Engine({ extraRules: [{ id: 'custom.a', s: 9, lits: ['x'], re: /x/ }] }), /score/);
  assert.throws(() => new Engine({ extraRules: [{ id: 'custom.a', s: 3, lits: ['X'], re: /x/ }] }), /lower-case/);
  assert.throws(() => new Engine({ extraRules: [{ id: 'custom.a', s: 3, re: /x/ }] }), /literals/);
  assert.throws(() => new Engine({ extraRules: [{ id: 'custom.a', s: 3, lits: ['x'], re: /x/g }] }), /g or y flag/);
  assert.throws(() => new Engine({ extraRules: [{ id: 'sqli.union-select', s: 3, lits: ['x'], re: /x/ }] }), /duplicate/);
});

test('rules apply only to the locations they are meant for', () => {
  // Header-splitting needs a line context; a line break inside a JSON body value is ordinary text.
  const crlf = 'value\r\nSet-Cookie: session=abc';
  assert.ok(score(strict, crlf, LOC.HEADER) >= 4);
  assert.ok(score(strict, crlf, LOC.QUERY) >= 4);
  assert.equal(score(strict, 'first line\r\nsecond line', LOC.BODY), 0);
});

test('time budget stops the scan of an oversized value', () => {
  const e = new Engine({ level: 2 });
  e.deadline = 1; // long past
  e.timedOut = false;
  e.scan('a b c '.repeat(40000), LOC.BODY, false, null, null);
  assert.equal(e.timedOut, true);
});
