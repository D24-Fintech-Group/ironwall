'use strict';
// Usage: node test/tools/heldout-report.js
// Runs the held-out corpora through the engine at every sensitivity and prints everything that
// was missed or wrongly blocked. Nothing here is tuned against; the output is the measurement.

const { Engine } = require('../../lib/engine');
const { LOC_NAMES } = require('../../lib/loc');
const { load } = require('../helpers/corpus');

const main = new Set(load('attacks.txt').concat(load('benign.txt')).map((i) => i.value));
for (const [name, level, threshold] of [['balanced', 1, 5], ['strict', 2, 4], ['paranoid', 3, 3]]) {
  const engine = new Engine({ level });
  for (const [file, expectBlocked] of [['heldout-attacks.txt', true], ['heldout-benign.txt', false]]) {
    const items = load(file).filter((i) => !main.has(i.value));
    let total = 0; let blocked = 0;
    const wrong = [];
    for (const item of items) {
      for (const loc of item.locs) {
        total++;
        const out = [];
        const score = engine.scan(item.value, loc, false, out, null);
        const isBlocked = score >= threshold;
        if (isBlocked) blocked++;
        if (isBlocked !== expectBlocked) wrong.push('    ' + file + ':' + item.line + ' [' + LOC_NAMES[loc] + '] score ' + score + '  ' + JSON.stringify(item.value).slice(0, 100) + (out.length ? '   <- ' + out.map((m) => m.id + '+' + m.score).join(' ') : ''));
      }
    }
    console.log(name.padEnd(9) + file.padEnd(22) + blocked + '/' + total + ' blocked (' + (100 * blocked / total).toFixed(1) + '%)');
    if (name === 'strict' || (name === 'balanced' && !expectBlocked)) for (const w of wrong) console.log(w);
  }
}
