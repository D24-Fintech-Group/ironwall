#!/usr/bin/env node
'use strict';

const path = require('path');

const args = process.argv.slice(2);
const cmd = args[0];
const json = args.includes('--json');
const MARK = { ok: 'ok  ', warn: 'WARN', fail: 'FAIL' };
const commands = require('../lib/cli/list');

function print(rows) {
  for (const r of rows) {
    console.log(MARK[r.level] + '  ' + r.check + ': ' + r.detail);
    if (r.packages) {
      for (const p of r.packages.slice(0, 25)) console.log('        ' + p);
      if (r.packages.length > 25) console.log('        ... and ' + (r.packages.length - 25) + ' more');
    }
  }
}

function usage() {
  console.log([
    'ironwall - request firewall and runtime guards for Node.js',
    '',
    'Usage:',
    '  ironwall doctor [--json]          check this Node.js runtime and its start-up settings',
    '  ironwall audit [dir] [--json]     check a project\'s package.json and package-lock.json',
    '  ironwall check <value> [--sensitivity balanced|strict|paranoid]',
    '                                    show how the rule engine scores a value',
    '  ironwall scan <text> [--threshold 6] [--json]',
    '                                    score text for prompt injection before it reaches a model',
    '  ironwall rules [--json]           list the built-in rules',
    '  ironwall pq                       show post-quantum capabilities of this runtime',
    ...commands.map((c) => '  ' + ('ironwall ' + c.usage).padEnd(34) + c.summary),
    '  ironwall --version'
  ].join('\n'));
}

if (cmd === undefined || cmd === 'help' || cmd === '--help' || cmd === '-h') {
  usage();
} else if (cmd === '--version' || cmd === '-v' || cmd === 'version') {
  console.log(require('../package.json').version);
} else if (cmd === 'doctor') {
  const { doctor, NODE_BASELINE, CLOUDFLARE_AS_OF } = require('../lib/doctor');
  const rows = doctor();
  if (json) console.log(JSON.stringify(rows, null, 2));
  else {
    print(rows);
    // The two snapshots this check compares against are statements about a date, not about today.
    console.log('\nBaselines in this build: Node.js security releases as of ' + NODE_BASELINE.asOf + ', Cloudflare ranges as of ' + CLOUDFLARE_AS_OF + '.');
  }
  process.exitCode = rows.some((r) => r.level === 'fail') ? 1 : 0;
} else if (cmd === 'audit') {
  const dir = path.resolve(args.find((a, i) => i > 0 && !a.startsWith('--')) || '.');
  const result = require('../lib/doctor').audit(dir);
  if (json) console.log(JSON.stringify(result, null, 2));
  else {
    print(result.findings);
    console.log('\nThis is a structural check. Run "npm audit" for known vulnerabilities and "npm audit signatures" to verify registry signatures.');
  }
  process.exitCode = result.findings.some((r) => r.level === 'fail') ? 1 : 0;
} else if (cmd === 'check') {
  const si = args.indexOf('--sensitivity');
  const sensitivity = si !== -1 ? args[si + 1] : 'strict';
  const value = args.slice(1).filter((a, i, all) => a !== '--json' && a !== '--sensitivity' && all[i - 1] !== '--sensitivity').join(' ');
  if (!value) { usage(); process.exitCode = 2; } else {
    const { Guard } = require('../lib/guard');
    const g = new Guard({ sensitivity, log: false });
    const r = g.check(value);
    g.close();
    if (json) console.log(JSON.stringify(r, null, 2));
    else {
      console.log((r.blocked ? 'BLOCKED' : 'allowed') + '  score ' + r.score + ' (blocks at ' + g.cfg.blockScore + ' with sensitivity "' + sensitivity + '")');
      for (const m of r.matches) console.log('  ' + m.rule + '  +' + m.score + '  ' + JSON.stringify(m.match));
    }
    process.exitCode = r.blocked ? 1 : 0;
  }
} else if (cmd === 'scan') {
  const ti = args.indexOf('--threshold');
  const threshold = ti !== -1 ? Number(args[ti + 1]) : 6;
  const text = args.slice(1).filter((a, i, all) => a !== '--json' && a !== '--threshold' && all[i - 1] !== '--threshold').join(' ');
  if (!text || !Number.isFinite(threshold)) { usage(); process.exitCode = 2; } else {
    const r = require('../lib/llm').scanInput(text);
    const injected = r.score >= threshold;
    if (json) console.log(JSON.stringify(Object.assign({ threshold, injected }, r), null, 2));
    else {
      console.log((injected ? 'INJECTION' : 'clean') + '  score ' + r.score + ' (blocks at ' + threshold + ')');
      for (const f of r.findings) console.log('  ' + f.id.padEnd(30) + ' +' + f.weight + '  ' + JSON.stringify(f.match));
      if (r.truncated) console.log('  only the first ' + r.bytes + ' bytes were scanned');
    }
    process.exitCode = injected ? 1 : 0;
  }
} else if (cmd === 'rules') {
  const { Guard } = require('../lib/guard');
  const g = new Guard({ sensitivity: 'paranoid', log: false });
  const rules = g.rules();
  g.close();
  if (json) console.log(JSON.stringify(rules, null, 2));
  else for (const r of rules) console.log(r.id.padEnd(30) + ' ' + r.score + '  ' + r.description);
} else if (cmd === 'pq') {
  console.log(JSON.stringify(require('../lib/tls').pqStatus(), null, 2));
} else if (commands.some((c) => c.name === cmd)) {
  const command = commands.find((c) => c.name === cmd);
  const io = { json, cwd: process.cwd(), out: (text) => console.log(text), err: (text) => console.error(text) };
  Promise.resolve()
    .then(() => command.run(args.slice(1).filter((a) => a !== '--json'), io))
    .then((code) => { process.exitCode = typeof code === 'number' ? code : 0; })
    .catch((e) => { console.error('ironwall ' + cmd + ': ' + (e && e.message ? e.message : String(e))); process.exitCode = 1; });
} else {
  console.error('Unknown command: ' + cmd + '\n');
  usage();
  process.exitCode = 2;
}
