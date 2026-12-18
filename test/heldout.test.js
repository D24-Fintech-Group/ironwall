'use strict';

// Held-out corpora: payloads and benign values that were written after the rules they are run
// against, to see how the pattern layer does on input it was not tuned for.
//
//   heldout-*   first set. Its first run (before any change) is recorded in docs/TEST-RESULTS.md;
//               eleven of its misses and two of its false positives were then fixed.
//   heldout2-*  second set, written after those fixes and never tuned against.
//
// The assertions are deliberately loose: the purpose is to notice a regression, and to print the
// measured numbers on every run. The exact figures are in docs/TEST-RESULTS.md.

const test = require('node:test');
const assert = require('node:assert/strict');
const { Engine } = require('../lib/engine');
const { load } = require('./helpers/corpus');
const sql = require('../lib/rasp/sql');
const shell = require('../lib/rasp/shell');
const outbound = require('../lib/rasp/outbound');
const { inputsOf } = require('../lib/rasp/inputs');

const strict = new Engine({ level: 2 });
const THRESHOLD = 4;

// Values that also occur in a corpus the rules were tuned against say nothing about unseen input; they are left out.
const tuned = new Set(load('attacks.txt').concat(load('benign.txt')).map((i) => i.value));
const tunedAndFirst = new Set(Array.from(tuned).concat(load('heldout-attacks.txt').concat(load('heldout-benign.txt')).map((i) => i.value)));

function measure(file) {
  const exclude = file.startsWith('heldout2') ? tunedAndFirst : tuned;
  const items = load(file).filter((i) => !exclude.has(i.value));
  let total = 0;
  let blocked = 0;
  const passed = [];
  const stopped = [];
  for (const item of items) {
    for (const loc of item.locs) {
      total++;
      if (strict.scan(item.value, loc, false, null, null) >= THRESHOLD) { blocked++; stopped.push(item); } else passed.push(item);
    }
  }
  return { total, blocked, passed, stopped };
}

for (const [attacks, benign, minBlocked, maxFalse] of [['heldout-attacks.txt', 'heldout-benign.txt', 0.95, 0.01], ['heldout2-attacks.txt', 'heldout2-benign.txt', 0.84, 0.04]]) {
  test('pattern layer on ' + attacks + ' and ' + benign, (t) => {
    const a = measure(attacks);
    const b = measure(benign);
    t.diagnostic(attacks + ': ' + a.blocked + '/' + a.total + ' blocked (' + (100 * a.blocked / a.total).toFixed(1) + '%)');
    t.diagnostic(benign + ': ' + b.blocked + '/' + b.total + ' wrongly blocked (' + (100 * b.blocked / b.total).toFixed(1) + '%)');
    assert.ok(a.blocked / a.total >= minBlocked, 'attacks blocked: ' + a.blocked + '/' + a.total);
    assert.ok(b.blocked / b.total <= maxFalse, 'benign blocked: ' + b.blocked + '/' + b.total + ' ' + JSON.stringify(Array.from(new Set(b.stopped.map((i) => i.value)))));
  });
}

test('what the patterns miss is stopped where it would do harm', (t) => {
  // For every held-out SQL, command and URL payload that the pattern layer lets through, put it
  // where it is meant to go (a concatenated query, a shell command line, an outbound URL) and ask
  // the runtime guard for that sink.
  const idx = (v) => inputsOf({ path: '/t', pathDecoded: '/t', inputs: [v], inputIndex: null });
  const notStopped = [];
  let checked = 0;
  let considered = 0;
  for (const file of ['heldout-attacks.txt', 'heldout2-attacks.txt']) {
    const seen = new Set();
    const m = measure(file);
    considered += m.total;
    for (const item of m.passed) {
      if (seen.has(item.value) || item.locs.length !== 2) continue;
      seen.add(item.value);
      const v = item.value;
      let ok = null;
      if (item.section === 'sqli') {
        const query = v.includes("'") ? "SELECT * FROM t WHERE a = '" + v + "' AND b = 1" : 'SELECT * FROM t WHERE id = ' + v;
        ok = sql.findInjection(query, idx(v), null) !== null;
      } else if (item.section === 'cmdi') ok = shell.findCommandInjection('ping -c 1 ' + v, idx(v)) !== null;
      else if (item.section === 'ssrf') ok = outbound.checkUrl(v).ok === false;
      if (ok === null) continue;
      checked++;
      if (!ok) notStopped.push(file + ': ' + v);
    }
  }
  t.diagnostic(checked + ' pattern-layer misses in the SQL, command and URL sections; ' + (checked - notStopped.length) + ' stopped by the runtime guard for their sink');
  // The floor is on the corpus, not on the number of misses: fewer misses is the point of the
  // work, and a floor on them would reward leaving a payload undetected. What would make this
  // test vacuous is a corpus that failed to load, so that is what is asserted.
  assert.ok(considered >= 400, 'the held-out corpora did not load: ' + considered + ' checks');
  assert.deepEqual(notStopped, []);
});
