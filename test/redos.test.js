'use strict';

// A firewall whose own patterns can be driven into catastrophic backtracking is a denial-of-service
// vector. These tests time every rule, and the whole engine, on inputs built to be as hard as possible.

const test = require('node:test');
const assert = require('node:assert/strict');
const { Engine } = require('../lib/engine');
const { normalize } = require('../lib/normalize');
const { LOC } = require('../lib/loc');
const { adversarialInputs } = require('./helpers/adversarial');

const SIZE = 20000;
// Generous limits: the point is to catch super-linear behaviour (seconds), not to benchmark.
const RULE_LIMIT_MS = 250;
const ENGINE_LIMIT_MS = 1500;

const engine = new Engine({ level: 3 });

function time(fn) {
  const t = process.hrtime.bigint();
  fn();
  return Number(process.hrtime.bigint() - t) / 1e6;
}

test('no single rule is slow on adversarial input', () => {
  const cache = new Map();
  const norm = (input) => { let v = cache.get(input); if (v === undefined) { v = normalize(input, false); cache.set(input, v); if (cache.size > 1500) cache.clear(); } return v; };
  const slow = [];
  let worst = 0;
  for (const r of engine.rules) {
    for (const [name, input] of adversarialInputs(r, SIZE)) {
      const nv = norm(input);
      const subjects = [r.v === 'norm' ? nv.norm : r.v === 'd1' ? nv.d1 : r.v === 'raw' ? nv.rawd : r.v === 'jn' ? nv.jn : nv.nows];
      if (r.sql && nv.sql) subjects.push(nv.sql);
      for (const s of subjects) {
        const ms = time(() => r.re.exec(s));
        if (ms > worst) worst = ms;
        if (ms > RULE_LIMIT_MS) slow.push(r.id + ' ' + ms.toFixed(0) + ' ms on ' + name);
      }
    }
  }
  assert.deepEqual(slow, []);
  test.info = worst;
});

test('the whole engine stays fast on adversarial values of 100 kB', () => {
  const units = ["' or ", 'select a,', '<a x=', '${${', '../', '; cat ', 'union select ', '((((', '{{a', "' or '", ' or 1=', 'case when a then ', 'http://a@', '%2527', '&#x41;', '\\u0041', '<!--', '/*', 'a=a&', '"><', 'javascript:', 'on', ' and ', '||', '$(', '`', '\n', '\u00e9', 'x\r\n'];
  let worst = 0;
  let worstUnit = '';
  for (const u of units) {
    const value = u.repeat(Math.ceil(100000 / u.length)).slice(0, 100000);
    for (const loc of [LOC.QUERY, LOC.BODY, LOC.HEADER]) {
      const ms = time(() => engine.scan(value, loc, false, null, null));
      if (ms > worst) { worst = ms; worstUnit = u; }
    }
  }
  assert.ok(worst < ENGINE_LIMIT_MS, 'slowest: ' + worst.toFixed(0) + ' ms on repeated ' + JSON.stringify(worstUnit));
});

test('normalisation is linear in the input length', () => {
  const build = (n) => '%25'.repeat(n) + '&amp;'.repeat(n) + '\\u0041'.repeat(n) + '%c0%ae'.repeat(n);
  const small = time(() => normalize(build(2000), false));
  const large = time(() => normalize(build(20000), false));
  // Ten times the input may take a good deal more than ten times as long on a busy machine, but not a hundred times.
  assert.ok(large < Math.max(50, small * 100), 'small ' + small.toFixed(2) + ' ms, large ' + large.toFixed(2) + ' ms');
});

test('patterns outside the rule set are linear too', () => {
  const llm = require('../lib/llm');
  const { LEAK_RE } = require('../lib/response');
  const scanner = require('../lib/scanner');
  const atoms = ['a', '1', ' ', '\t', '\n', '\r', "'", '"', '(', ')', '{', '<', '=', ';', ':', ',', '.', '/', '\\', '-', '&', '|', '%', '$', '#', '@', '!', '?'];
  const words = ['ignore ', 'you are now ', 'system: ', '\n  at ', '\n    at Object.a (/x', 'at Object (/', '![a](http://x/?', '-----BEGIN PRIVATE KEY-----', 'Bearer ', 'eyJ', 'sk-', 'https://a:b', '/.env', '/wp-', 'sqlmap'];
  const units = atoms.concat(words);
  for (const a of atoms) for (const b of ['\n', ' ', 'a', '.', '/', ':']) if (a !== b) units.push(a + b);
  const slow = [];
  const run = (name, limit, fn) => {
    for (const u of units) {
      const input = u.repeat(Math.ceil(65536 / u.length)).slice(0, 65536);
      const ms = time(() => fn(input));
      if (ms > limit) slow.push(name + ' ' + ms.toFixed(0) + ' ms on repeated ' + JSON.stringify(u));
    }
  };
  run('leak guard', 200, (s) => LEAK_RE.test(s));
  run('llm.scanInput', 400, (s) => llm.scanInput(s));
  run('llm.scanOutput', 600, (s) => llm.scanOutput(s));
  run('llm.sanitizeInput', 200, (s) => llm.sanitizeInput(s));
  run('scanner path', 100, (s) => scanner.scannerPath(s.slice(0, 4096), scanner.compileExtensions(scanner.DEFAULT_SCRIPT_EXTENSIONS)));
  run('scanner user agent', 100, (s) => { scanner.attackTool(s.slice(0, 8192)); scanner.aiCrawler(s.slice(0, 8192)); });
  assert.deepEqual(slow, []);
});
