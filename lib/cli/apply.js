'use strict';

/**
 * ironwall apply: write what the firewall has learned as proposed settings, for review.
 * Nothing changes until the file is switched on with learn: { apply: true }.
 */

const path = require('node:path');
const L = require('../core/learn');

function option(args, name) {
  const i = args.indexOf(name);
  return i !== -1 && i + 1 < args.length ? args[i + 1] : undefined;
}

function summary(options) {
  const routes = Object.keys(options.routes || {}).length;
  const origins = ((options.csrf && options.csrf.trustedOrigins) || []).length;
  const modes = Object.keys((options.rules && options.rules.modes) || {}).length;
  const decided = Object.keys((options.learn && options.learn.decided) || {}).length;
  return routes + ' route' + (routes === 1 ? '' : 's') + ', ' + origins + ' trusted origin' + (origins === 1 ? '' : 's') + ', ' + modes + ' rule mode' + (modes === 1 ? '' : 's') + ', ' + decided + ' decision' + (decided === 1 ? '' : 's') + ' answered "no"';
}

module.exports = {
  name: 'apply',
  summary: 'write the learned settings for review',
  // Also: --dir <dir> (where the store is), --dry-run (print, write nothing). The usage line is kept to the help column.
  usage: 'apply [--write <file>]',

  run(args, io) {
    const dir = path.resolve(io.cwd, option(args, '--dir') || '.ironwall');
    const target = path.resolve(io.cwd, option(args, '--write') || L.LEARNED_FILE);
    const problems = [];
    const store = new L.LearnStore({ dir, readOnly: true, warn: (key, message) => problems.push(message) });
    for (const p of problems) io.err(p);
    if (!store.loaded) {
      io.err('Nothing to apply: ' + path.join(dir, L.STORE_FILE) + ' does not exist or cannot be used. A firewall that has seen traffic writes it every 30 seconds (learn.dir, default .ironwall/).');
      return 1;
    }
    const now = Date.now();
    const open = store.decisions(now);
    const proposed = store.proposal(now);
    if (args.includes('--dry-run')) {
      if (io.json) io.out(JSON.stringify({ file: target, written: false, options: proposed }, null, 2));
      else io.out('Would add to ' + target + ': ' + summary(proposed) + '\n' + JSON.stringify(proposed, null, 2));
      return 0;
    }
    let result;
    try {
      result = L.writeLearned(target, proposed, { now, version: store.previousVersion, decisions: open, observed: store.observed() });
    } catch (e) {
      io.err((e && e.message) || String(e));
      return 1;
    }
    if (io.json) { io.out(JSON.stringify({ file: result.file, written: true, added: result.added, options: result.options }, null, 2)); return 0; }
    io.out('Wrote ' + result.file + ' (' + summary(result.options) + '; ' + result.added + ' new).');
    io.out('Review it. It takes effect when the firewall is started with  learn: { apply: true }  and never before.');
    return 0;
  }
};
