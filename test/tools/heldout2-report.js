'use strict';
// Usage: node test/tools/heldout2-report.js
// The second held-out corpora, run once after the fixes that followed the first held-out run.

const { Engine } = require('../../lib/engine');
const { LOC_NAMES } = require('../../lib/loc');
const { load } = require('../helpers/corpus');

const known = new Set(load('attacks.txt').concat(load('benign.txt'), load('heldout-attacks.txt'), load('heldout-benign.txt')).map((i) => i.value));
for (const [name, level, threshold] of [['balanced', 1, 5], ['strict', 2, 4], ['paranoid', 3, 3]]) {
  const engine = new Engine({ level });
  for (const [file, expectBlocked] of [['heldout2-attacks.txt', true], ['heldout2-benign.txt', false]]) {
    const items = load(file).filter((i) => !known.has(i.value));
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
    if (name === 'strict') for (const w of wrong) console.log(w);
  }
}
