'use strict';

/**
 * ironwall decisions: the open decisions a firewall has collected, read from the file its
 * learning store writes. The command reads; the two switches that change something
 * (--promote, --demote) leave a request the running firewall takes at its next sweep.
 */

const fs = require('node:fs');
const path = require('node:path');
const L = require('../core/learn');
const { logSafe } = require('../util');

function option(args, name) {
  const i = args.indexOf(name);
  return i !== -1 && i + 1 < args.length ? args[i + 1] : undefined;
}

function secret() {
  const s = process.env.IRONWALL_SECRET;
  return typeof s === 'string' && s.length >= 32 ? Buffer.from(s) : null;
}

function age(d) {
  if (d.ageDays >= 1) return d.ageDays + 'd';
  const hours = Math.floor(d.age / 3600000);
  return hours >= 1 ? hours + 'h' : 'new';
}

function table(open) {
  // A decision id carries the request path that produced it, and the evidence carries route
  // names: both are attacker-controlled, and this goes to a terminal. Strip escapes and
  // line breaks, or a request can repaint the operator's screen.
  const rows = open.map((d) => ({
    age: age(d), id: logSafe(d.id, 60), suggestion: logSafe(d.suggestion, 200),
    question: logSafe(d.question, 300), evidence: logSafe(d.evidence, 300)
  }));
  const width = Math.min(60, Math.max(8, ...rows.map((d) => d.id.length)));
  const lines = ['AGE   ' + 'DECISION'.padEnd(width) + '  SUGGESTED ANSWER'];
  for (const d of rows) {
    lines.push(d.age.padEnd(6) + d.id.padEnd(width) + '  ' + d.suggestion);
    lines.push('      ' + d.question);
    if (d.evidence !== '') lines.push('      evidence: ' + d.evidence);
  }
  return lines.join('\n');
}

module.exports = {
  name: 'decisions',
  summary: 'list what only the team can answer',
  // Also: --dir <dir>, --promote <rule> / --demote <rule> [--to learn|guard|block]. The usage line is kept to the help column.
  usage: 'decisions [--json]',

  run(args, io) {
    const dir = path.resolve(io.cwd, option(args, '--dir') || '.ironwall');
    const up = option(args, '--promote');
    const down = option(args, '--demote');
    if (args.includes('--promote') || args.includes('--demote')) {
      const rule = String(up !== undefined ? up : down || '').toLowerCase();
      const to = option(args, '--to');
      if (!L.RULE_ID.test(rule) || (to !== undefined && !['learn', 'guard', 'block'].includes(to))) {
        io.err('usage: ironwall decisions --promote <rule> | --demote <rule> [--to learn|guard|block] [--dir <dir>]');
        return 2;
      }
      const entry = { action: up !== undefined ? 'promote' : 'demote', rule, at: Date.now() };
      if (to !== undefined) entry.to = to;
      const file = L.queueRequest(dir, entry, secret());
      const text = entry.action + ' ' + rule + (to !== undefined ? ' to ' + to : '') + ' was left in ' + file + '; a running firewall takes it within 30 seconds, a stopped one at its next start';
      if (io.json) io.out(JSON.stringify({ queued: entry, file }, null, 2)); else io.out(text);
      return 0;
    }
    const file = path.join(dir, L.STORE_FILE);
    const problems = [];
    const store = new L.LearnStore({ dir, readOnly: true, warn: (key, message) => problems.push(message) });
    for (const p of problems) io.err(p);
    if (!store.loaded) {
      if (io.json) io.out('[]');
      else if (!fs.existsSync(file)) io.out('Nothing has been learned yet: ' + file + ' does not exist. A firewall that has seen traffic writes it every 30 seconds (learn.dir, default .ironwall/).');
      return problems.length !== 0 ? 1 : 0;
    }
    const open = store.decisions(Date.now());
    if (io.json) { io.out(JSON.stringify(open, null, 2)); return 0; }
    if (open.length === 0) { io.out('No open decisions. ' + store.routes.size + ' routes and ' + store.rules.size + ' rules are on record in ' + file + '.'); return 0; }
    io.out(open.length + ' open decision' + (open.length === 1 ? '' : 's') + ' (' + file + ')\n');
    io.out(table(open));
    io.out('\n"ironwall apply" writes the suggested answers to ' + L.LEARNED_FILE + ' for review.');
    return 0;
  }
};
