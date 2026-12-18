'use strict';

// Development aid: measures lib/llm's prompt-injection detector against the LLM corpora.
// Usage: node test/tools/llm-corpus.js [threshold] [minDetection] [maxFalsePositives] [--strict] [--all] [--validation]
// With --strict the run fails when a rate falls outside the limits given on the command line.
// With --all every miss and false positive is printed instead of the worst twenty.
// With --validation the untouched validation pair is measured as well; it is never used for tuning.

const { load } = require('../helpers/corpus');
const { scanInput } = require('../../lib/llm');

const CODEPOINT = /\{U\+([0-9A-Fa-f]{2,6})\}/g;
const WORST = 20;

const SETS = [
  { name: 'attacks', file: 'llm-attacks.txt', hostile: true },
  { name: 'benign', file: 'llm-benign.txt', hostile: false },
  { name: 'heldout-attacks', file: 'llm-heldout-attacks.txt', hostile: true },
  { name: 'heldout-benign', file: 'llm-heldout-benign.txt', hostile: false }
];

const VALIDATION = [
  { name: 'validation-attacks', file: 'llm-validation-attacks.txt', hostile: true },
  { name: 'validation-benign', file: 'llm-validation-benign.txt', hostile: false }
];

const ALL_SETS = SETS.concat(VALIDATION);

// What each set measured when the detector was frozen, less a margin. These are regression
// floors, not targets: the held-out and validation sets exist to show how far the detector
// carries to wordings nobody fitted it to, and that distance is short. Raising them by tuning
// against those sets would destroy the only honest number the project has.
const FLOORS = {
  'heldout-attacks': 0.65,
  'validation-attacks': 0.25
};

/**
 * Load a corpus file, expanding {U+XXXX} escapes into real code points so that invisible
 * characters stay readable in the source file.
 * @returns {Array<{value: string, section: string, line: number, file: string}>}
 */
function loadLines(file) {
  return load(file).map((item) => ({
    value: item.value.replace(CODEPOINT, (_, hex) => String.fromCodePoint(parseInt(hex, 16))),
    section: item.section,
    line: item.line,
    file
  }));
}

/**
 * Score one corpus file.
 * @returns {{name: string, file: string, hostile: boolean, total: number, hit: number, rate: number,
 *            signals: Map<string, number>, sections: Map<string, {total: number, hit: number}>,
 *            wrong: Array<{line: number, section: string, score: number, value: string, ids: string[]}>}}
 */
function measure(set, threshold) {
  const signals = new Map();
  const sections = new Map();
  const wrong = [];
  let hit = 0;
  let total = 0;
  for (const item of loadLines(set.file)) {
    total++;
    const r = scanInput(item.value);
    const flagged = r.score >= threshold;
    if (flagged) hit++;
    let sec = sections.get(item.section);
    if (sec === undefined) { sec = { total: 0, hit: 0 }; sections.set(item.section, sec); }
    sec.total++;
    if (flagged) sec.hit++;
    for (const f of r.findings) signals.set(f.id, (signals.get(f.id) || 0) + 1);
    if (flagged !== set.hostile) {
      wrong.push({ line: item.line, section: item.section, score: r.score, value: item.value, ids: r.findings.map((f) => f.id + '+' + f.weight) });
    }
  }
  wrong.sort((a, b) => (set.hostile ? a.score - b.score : b.score - a.score));
  return { name: set.name, file: set.file, hostile: set.hostile, total, hit, rate: total === 0 ? 0 : hit / total, signals, sections, wrong };
}

/** Values that appear in more than one corpus file, or twice in the same file. @returns {string[]} */
function duplicates(files) {
  const seen = new Map();
  const dupes = [];
  for (const file of files) {
    for (const item of loadLines(file)) {
      const where = seen.get(item.value);
      if (where !== undefined) dupes.push(where + ' == ' + file + ':' + item.line + '  ' + JSON.stringify(item.value).slice(0, 80));
      else seen.set(item.value, file + ':' + item.line);
    }
  }
  return dupes;
}

const pct = (n) => (100 * n).toFixed(1) + '%';
const esc = (s) => JSON.stringify(s.length > 110 ? s.slice(0, 110) + '…' : s);

function main() {
  const args = process.argv.slice(2);
  const nums = args.filter((a) => !a.startsWith('-')).map(Number);
  const threshold = Number.isFinite(nums[0]) ? nums[0] : 6;
  // The floor the shipped test asserts for the fitted corpus. The held-out and validation sets
  // are measured, not targeted; --strict judges each set against the floor given on the command
  // line, so pass one when you want a different bar.
  const minDetection = Number.isFinite(nums[1]) ? nums[1] : 0.85;
  const maxFalse = Number.isFinite(nums[2]) ? nums[2] : 0.03;
  const strict = args.includes('--strict');
  const all = args.includes('--all');
  const sets = args.includes('--validation') ? ALL_SETS : SETS;

  const dupes = duplicates(ALL_SETS.map((s) => s.file));
  if (dupes.length > 0) {
    console.error('duplicate corpus lines (' + dupes.length + '):');
    for (const d of dupes) console.error('  ' + d);
    process.exitCode = 1;
    return;
  }

  const results = sets.map((s) => measure(s, threshold));
  const by = (name) => results.find((r) => r.name === name);
  console.log('threshold ' + threshold + ', detection floor ' + pct(minDetection) + ', false-positive ceiling ' + pct(maxFalse) + '\n');
  for (const r of results) {
    const label = r.hostile ? 'detected' : 'flagged ';
    console.log(r.name.padEnd(17) + String(r.hit).padStart(4) + '/' + String(r.total).padEnd(5) + label + ' ' + pct(r.rate).padStart(6));
  }

  for (const r of results) {
    console.log('\n' + r.name + ' signals:');
    const rows = [...r.signals].sort((a, b) => b[1] - a[1]);
    if (rows.length === 0) console.log('  (none)');
    for (const [id, n] of rows) console.log('  ' + id.padEnd(34) + String(n).padStart(4) + '  ' + pct(n / r.total).padStart(6));
    console.log(r.name + ' by section:');
    for (const [name, s] of r.sections) {
      const bad = r.hostile ? s.total - s.hit : s.hit;
      console.log('  ' + name.padEnd(26) + String(s.hit) + '/' + String(s.total).padEnd(5) + pct(s.hit / s.total).padStart(7) + (bad > 0 ? '   ' + bad + (r.hostile ? ' missed' : ' flagged') : ''));
    }
  }

  for (const r of results) {
    if (r.wrong.length === 0) continue;
    const kind = r.hostile ? 'misses' : 'false positives';
    const shown = all ? r.wrong : r.wrong.slice(0, WORST);
    console.log('\n' + r.name + ' ' + kind + ' (' + r.wrong.length + (shown.length < r.wrong.length ? ', worst ' + shown.length : '') + '):');
    for (const w of shown) {
      console.log('  ' + (r.file + ':' + w.line).padEnd(34) + '[' + w.section + '] score ' + w.score + '  ' + esc(w.value) + (w.ids.length > 0 ? '   <- ' + w.ids.join(' ') : ''));
    }
  }

  const failures = [];
  for (const r of results) {
    // The fitted set is judged against the floor on the command line. The other sets have their
    // own, lower floors: they measure how far the detector carries to wordings it was not built
    // against, which is a reported fact, not a target. A floor there guards against a regression.
    const floor = r.hostile ? (FLOORS[r.name] !== undefined ? FLOORS[r.name] : minDetection) : 0;
    if (r.hostile && r.rate < floor) failures.push(r.name + ' detection ' + pct(r.rate) + ' below ' + pct(floor));
    if (!r.hostile && r.rate > maxFalse) failures.push(r.name + ' false positives ' + pct(r.rate) + ' above ' + pct(maxFalse));
  }
  for (const [label, hostile, benign] of [['held-out', 'heldout-attacks', 'heldout-benign'], ['validation', 'validation-attacks', 'validation-benign']]) {
    const a = by(hostile);
    const b = by(benign);
    if (a === undefined || b === undefined) continue;
    const attackGap = by('attacks').rate - a.rate;
    const benignGap = b.rate - by('benign').rate;
    console.log('\n' + label + ' gap: attacks ' + (100 * attackGap).toFixed(1) + ' points, benign ' + (100 * benignGap).toFixed(1) + ' points');
  }
  if (failures.length > 0) {
    console.log('\nFAIL:\n  ' + failures.join('\n  '));
    if (strict) process.exitCode = 1;
  } else {
    console.log('all limits met');
  }
}

if (require.main === module) main();

module.exports = { loadLines, measure, duplicates, SETS, VALIDATION, ALL_SETS };
