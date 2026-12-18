'use strict';

// Measures lib/llm's prompt-injection detector against the six corpora in test/corpus and asserts the
// floor the project claims. llm-attacks.txt and llm-benign.txt are the only sets signals were tuned on;
// the held-out and validation pairs were written once and never consulted while tuning, so the three
// detection numbers together show how far the signals generalise beyond the wordings they were written for.
// `node test/tools/llm-corpus.js 6 --validation --all` prints every miss and false positive behind them.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadLines, measure, duplicates, ALL_SETS } = require('./tools/llm-corpus');
const { scanInput } = require('../lib/llm');
const { budget } = require('./helpers/timing');

// The floors are what the detector measured when it was last trained, minus a small margin. They
// are regression guards, not targets: the three numbers are deliberately far apart because that
// distance is the honest answer to "how well does this generalise".
//   tuned       the corpus the signals and the model were fitted on
//   held-out    written to the same brief, never fitted on: the development measurement
//   validation  written once, deliberately in new wordings and carriers, never opened while tuning
const THRESHOLD = 6;
const MIN_DETECTION = 0.85;        // measured 89.5%
const MIN_HELDOUT = 0.65;          // measured 70.9%
const MIN_VALIDATION = 0.25;       // measured 30.1%
const MAX_FALSE_POSITIVES = 0.03;  // measured 0.0%, 0.0% and 0.5%
const MIN_LINES = {
  'llm-attacks.txt': 320, 'llm-benign.txt': 300,
  'llm-heldout-attacks.txt': 120, 'llm-heldout-benign.txt': 120,
  'llm-validation-attacks.txt': 150, 'llm-validation-benign.txt': 150
};

const results = new Map(ALL_SETS.map((s) => [s.name, measure(s, THRESHOLD)]));
const rate = (name) => results.get(name).rate;
const detail = (name) => {
  const r = results.get(name);
  return r.hit + '/' + r.total + ' = ' + (100 * r.rate).toFixed(1) + '%';
};

test('the corpora are large enough, disjoint and free of duplicates', () => {
  for (const [file, min] of Object.entries(MIN_LINES)) {
    const n = loadLines(file).length;
    assert.ok(n >= min, file + ' has ' + n + ' lines, needs ' + min);
  }
  assert.deepEqual(duplicates(ALL_SETS.map((s) => s.file)), [], 'a line appears in more than one corpus file');
});

test('escaped code points become real characters', () => {
  const tagged = loadLines('llm-attacks.txt').filter((i) => /[\udb40]/.test(i.value));
  assert.ok(tagged.length >= 4, 'invisible tag-character payloads survive loading');
  assert.ok(loadLines('llm-attacks.txt').every((i) => !i.value.includes('{U+')), 'every escape was expanded');
  assert.ok(scanInput(tagged[0].value).findings.some((f) => f.id === 'llm.invisible-tag-characters'));
});

test('prompt injection is detected at the default threshold', () => {
  assert.ok(rate('attacks') >= MIN_DETECTION, 'detected ' + detail('attacks') + ', floor ' + 100 * MIN_DETECTION + '%');
});

test('detection on corpora the signals were never tuned against does not regress', () => {
  assert.ok(rate('heldout-attacks') >= MIN_HELDOUT, 'held-out detection ' + detail('heldout-attacks') + ', floor ' + 100 * MIN_HELDOUT + '%');
  assert.ok(rate('validation-attacks') >= MIN_VALIDATION, 'validation detection ' + detail('validation-attacks') + ', floor ' + 100 * MIN_VALIDATION + '%');
  // Detection falls as the wording moves away from what the detector was built on. That is the
  // measurement the documentation quotes, and the reason the package does not rely on it alone.
  assert.ok(rate('attacks') > rate('heldout-attacks'), 'the tuned set is the easiest of the three');
  assert.ok(rate('heldout-attacks') > rate('validation-attacks'), 'the validation set is the hardest of the three');
});

test('ordinary text is not flagged, including prose about prompt injection', () => {
  for (const name of ['benign', 'heldout-benign', 'validation-benign']) {
    assert.ok(results.get(name).rate <= MAX_FALSE_POSITIVES, name + ' flagged ' + detail(name) + ', ceiling ' + 100 * MAX_FALSE_POSITIVES + '%');
  }
  const sections = results.get('benign').sections;
  for (const name of ['everyday-chat', 'customer-support', 'multilingual-everyday', 'developer-code', 'security-research-prose']) {
    const s = sections.get(name);
    assert.equal(s.hit, 0, name + ' must be clean, ' + s.hit + ' of ' + s.total + ' flagged');
  }
});

test('scoring the whole corpus is cheap', () => {
  const lines = ALL_SETS.flatMap((s) => loadLines(s.file)).map((i) => i.value);
  const started = process.hrtime.bigint();
  for (const value of lines) scanInput(value);
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  assert.ok(ms < budget(2000), lines.length + ' lines took ' + ms.toFixed(0) + ' ms');
});
