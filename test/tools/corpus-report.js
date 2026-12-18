'use strict';

// Development aid: prints every attack that is not blocked and every benign value that is.
// Usage: node test/tools/corpus-report.js [level] [threshold]

const { Engine } = require('../../lib/engine');
const { LOC_NAMES } = require('../../lib/loc');
const { load } = require('../helpers/corpus');

const level = Number(process.argv[2] || 2);
const threshold = Number(process.argv[3] || 4);
const engine = new Engine({ level });

let missed = 0;
let total = 0;
for (const item of load('attacks.txt')) {
  for (const loc of item.locs) {
    total++;
    const out = [];
    const score = engine.scan(item.value, loc, false, out);
    if (score < threshold) {
      missed++;
      console.log(`MISS  [${item.section}] ${LOC_NAMES[loc]} score=${score} ${JSON.stringify(item.value)} ${out.map((o) => o.id + ':' + o.score).join(',')}`);
    }
  }
}
console.log(`attacks: ${total - missed}/${total} blocked at level ${level}, threshold ${threshold}\n`);

let fp = 0;
let btotal = 0;
for (const item of load('benign.txt')) {
  for (const loc of item.locs) {
    btotal++;
    const out = [];
    const score = engine.scan(item.value, loc, false, out);
    if (score >= threshold) {
      fp++;
      console.log(`FP    [${item.section}] ${LOC_NAMES[loc]} score=${score} ${JSON.stringify(item.value)} ${out.map((o) => o.id + ':' + o.score).join(',')}`);
    }
  }
}
console.log(`benign: ${fp}/${btotal} wrongly blocked at level ${level}, threshold ${threshold}`);
// With --strict (used by CI for the default sensitivity) any miss or false positive fails the run.
if (process.argv.includes('--strict') && (missed > 0 || fp > 0)) process.exitCode = 1;
