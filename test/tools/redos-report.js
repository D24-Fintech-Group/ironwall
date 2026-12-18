'use strict';
// Times every rule against adversarial inputs built from its own literals; exits 1 when a rule is slower than the alarm.
// Usage: node test/tools/redos-report.js [size] [alarm-ms]
const { Engine } = require('../../lib/engine');
const { normalize } = require('../../lib/normalize');
const { adversarialInputs } = require('../helpers/adversarial');

const SIZE = Number(process.argv[2] || 20000);
const ALARM = Number(process.argv[3] || 30);
const engine = new Engine({ level: 3 });
const results = [];
let slow = 0;
const cache = new Map();
function norm(input) { let v = cache.get(input); if (!v) { v = normalize(input, false); cache.set(input, v); if (cache.size > 2000) cache.clear(); } return v; }
for (const r of engine.rules) {
  let worst = 0; let worstName = '';
  for (const [name, input] of adversarialInputs(r, SIZE)) {
    const nv = norm(input);
    const subject = r.v === 'norm' ? nv.norm : r.v === 'd1' ? nv.d1 : r.v === 'raw' ? nv.rawd : r.v === 'jn' ? nv.jn : nv.nows;
    const subjects = [subject];
    if (r.sql && nv.sql) subjects.push(nv.sql);
    for (const v of subjects) {
      const t = process.hrtime.bigint();
      r.re.exec(v);
      const ms = Number(process.hrtime.bigint() - t) / 1e6;
      if (ms > worst) { worst = ms; worstName = name; }
      if (ms > ALARM) { slow++; console.log('SLOW ' + ms.toFixed(0) + ' ms  ' + r.id + '  ' + name); }
    }
  }
  results.push([worst, r.id, worstName]);
}
results.sort((a, b) => b[0] - a[0]);
console.log('--- worst per rule (input size ' + SIZE + ') ---');
for (const [ms, id, name] of results.slice(0, 20)) console.log(ms.toFixed(1).padStart(9) + ' ms  ' + id.padEnd(32) + name);
if (slow > 0) { console.log(slow + ' measurement(s) above ' + ALARM + ' ms'); process.exitCode = 1; }
