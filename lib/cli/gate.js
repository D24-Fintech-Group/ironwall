'use strict';

/**
 * ironwall gate: fail a build when protection got worse.
 *
 * It fails (exit 1) when coverage is below --min, when it dropped against the baseline,
 * when a route that had a policy in the baseline has none now, when a new route has none,
 * or when a decision has been open for longer than --max-decision-age days (30 unless
 * said). The baseline is a file the team commits: `ironwall gate --write-baseline` writes
 * it and keeps the date each open decision was first seen.
 */

const fs = require('node:fs');
const path = require('node:path');
const { openWall, flags, readRoutes } = require('./config-file');

const DEFAULT_BASELINE = 'ironwall.baseline.json';

function readBaseline(file, mustExist) {
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch (e) {
    if (!mustExist && e && e.code === 'ENOENT') return null;
    throw new Error('ironwall: cannot read the baseline ' + file + ': ' + (e && e.message ? e.message : String(e)));
  }
  let data;
  try { data = JSON.parse(text); } catch (e) { throw new Error('ironwall: the baseline ' + file + ' is not JSON: ' + e.message); }
  if (data === null || typeof data !== 'object' || data.routes === null || typeof data.routes !== 'object') throw new Error('ironwall: ' + file + ' is not a baseline written by "ironwall gate --write-baseline"');
  return data;
}

module.exports = {
  name: 'gate',
  summary: 'fail the build when coverage drops',
  usage: 'gate [--min <score>] [--max-decision-age <days>] [--baseline <file>] [--write-baseline] [--routes <file>] [--json]',
  async run(args, io) {
    const f = flags(args, { '--min': 'number', '--max-decision-age': 'number', '--baseline': 'string', '--write-baseline': 'boolean', '--routes': 'string' });
    if (f.error !== '' || f.rest.length !== 0) { io.err('ironwall gate: ' + (f.error || 'unexpected argument ' + f.rest[0])); return 2; }
    const v = f.values;
    const file = path.resolve(io.cwd, v.baseline === undefined ? DEFAULT_BASELINE : v.baseline);
    let opened = null;
    try {
      opened = await openWall(io);
      const opts = v.routes === undefined ? {} : { discovery: readRoutes(io.cwd, v.routes) };
      if (v['write-baseline'] === true) {
        const next = opened.reporting.baseline(readBaseline(file, false), opts);
        fs.writeFileSync(file, JSON.stringify(next, null, 2) + '\n');
        if (io.json) io.out(JSON.stringify({ written: file, baseline: next }, null, 2));
        else io.out('baseline written to ' + file + ': coverage ' + next.score + ', ' + Object.keys(next.routes).length + ' routes, ' + Object.keys(next.decisions).length + ' open decisions');
        return 0;
      }
      // A baseline somebody named must be there; the default one is used when it is.
      const base = readBaseline(file, v.baseline !== undefined);
      if (v.min !== undefined) opts.min = v.min;
      if (v['max-decision-age'] !== undefined) opts.maxDecisionAgeDays = v['max-decision-age'];
      const result = opened.reporting.gate(base, opts);
      if (io.json) io.out(JSON.stringify(Object.assign({ baseline: base === null ? null : file }, result), null, 2));
      else {
        io.out((result.ok ? 'ok    ' : 'FAIL  ') + 'coverage ' + result.score + '/100' + (base !== null && typeof base.score === 'number' ? ' (baseline ' + base.score + ')' : '') + (v.min !== undefined ? ', minimum ' + v.min : ''));
        for (const x of result.failures) io.out('FAIL  ' + x.check + ': ' + x.detail);
        for (const n of result.notes) io.out('note  ' + n);
      }
      return result.ok ? 0 : 1;
    } catch (e) {
      io.err('ironwall gate: ' + (e && e.message ? e.message : String(e)));
      return 2;
    } finally {
      if (opened !== null) opened.wall.close();
    }
  }
};
