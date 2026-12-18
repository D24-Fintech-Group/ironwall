'use strict';
// Development aid: brute-force search for super-linear patterns.
// Every rule is run on repetitions of every one- and two-atom unit, alone and after each of the
// rule's own literals. A rule that needs more than a few milliseconds on 4 kB is reported.
// Usage: node test/tools/redos-search.js [size] [alarm-ms] [part] [parts]

const { Engine } = require('../../lib/engine');
const { normalize } = require('../../lib/normalize');

const SIZE = Number(process.argv[2] || 4000);
const ALARM = Number(process.argv[3] || 8);
const PART = Number(process.argv[4] || 0);
const PARTS = Number(process.argv[5] || 1);
const ATOMS = ['a', 'z', '1', '0', ' ', '\t', '\n', '\r', "'", '"', '`', '(', ')', '{', '}', '[', ']', '<', '>', '=', ';', ':', ',', '.', '/', '\\', '-', '_', '+', '*', '&', '|', '%', '$', '#', '@', '!', '?', '~', '^', '\0', '\u00e9', 'x1', '%2', '&#'];

const engine = new Engine({ level: 3 });
const rules = engine.rules;
const found = new Map();

function subjectOf(r, nv) { return r.v === 'norm' ? nv.norm : r.v === 'd1' ? nv.d1 : r.v === 'raw' ? nv.rawd : r.v === 'jn' ? nv.jn : nv.nows; }

function probe(input, label, only) {
  const nv = normalize(input, false);
  for (const r of only || rules) {
    const subjects = [subjectOf(r, nv)];
    if (r.sql && nv.sql) subjects.push(nv.sql);
    for (const s of subjects) {
      const t = process.hrtime.bigint();
      r.re.exec(s);
      const ms = Number(process.hrtime.bigint() - t) / 1e6;
      if (ms > ALARM) {
        const prev = found.get(r.id);
        if (prev === undefined || ms > prev[0]) found.set(r.id, [ms, label]);
      }
    }
  }
}

const rep = (unit) => unit.repeat(Math.ceil(SIZE / unit.length)).slice(0, SIZE);
let n = 0;
for (let i = 0; i < ATOMS.length; i++) {
  if (i % PARTS !== PART) continue;
  const a = ATOMS[i];
  probe(rep(a), JSON.stringify(a));
  for (const b of ATOMS) { if (b !== a) { probe(rep(a + b), JSON.stringify(a + b)); n++; } }
  // each rule's literals followed by a flood of the atom, and literal + atom repeated
  for (const r of rules) {
    for (const lit of r.lits.slice(0, 8).concat(r.and.slice(0, 4))) {
      probe(lit + rep(a), JSON.stringify(lit) + ' + flood ' + JSON.stringify(a), [r]);
      probe(rep(lit + a), 'repeat ' + JSON.stringify(lit + a), [r]);
      probe(rep(a) + lit, 'flood ' + JSON.stringify(a) + ' + ' + JSON.stringify(lit), [r]);
    }
  }
}
const rows = Array.from(found.entries()).sort((x, y) => y[1][0] - x[1][0]);
console.log('part ' + PART + '/' + PARTS + ': ' + n + ' two-atom units; ' + rows.length + ' rules above ' + ALARM + ' ms at ' + SIZE + ' chars');
for (const [id, [ms, label]] of rows) console.log(ms.toFixed(1).padStart(8) + ' ms  ' + id.padEnd(30) + label);
