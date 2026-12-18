'use strict';

// A firewall whose own patterns can be driven into catastrophic backtracking is a denial-of-service
// vector. These tests time every rule, and the whole engine, on inputs built to be as hard as possible.

const test = require('node:test');
const assert = require('node:assert/strict');
const { Engine } = require('../lib/engine');
const { normalize } = require('../lib/normalize');
const { LOC } = require('../lib/loc');
const { parseBoundary } = require('../lib/multipart');
const { adversarialInputs } = require('./helpers/adversarial');
const { budget } = require('./helpers/timing');

const SIZE = 20000;
// Generous limits: the point is to catch super-linear behaviour (seconds), not to benchmark.
// Every one of them is scaled to the machine (test/helpers/timing.js), because a build that
// goes red on a slower runner teaches a team to stop reading this file.
const RULE_LIMIT_MS = budget(250);
const ENGINE_LIMIT_MS = budget(1500);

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

test('the hand-written parsers are linear in their input', () => {
  const guard = new (require('../lib/guard').Guard)({ log: false });
  const R = require('../lib/core/request');
  const body = require('../lib/body');
  const newCtx = () => guard._context(
    { method: 'POST', url: '/', headers: { host: 'x' }, rawHeaders: ['host', 'x'], httpVersionMajor: 1, httpVersionMinor: 1, complete: true, socket: { remoteAddress: '203.0.113.9' } },
    { setHeader() {}, getHeader() {}, removeHeader() {}, writeHead() {}, end() {}, on() {}, headersSent: false }
  );
  const slow = [];
  // Each of these used to scan to the end of the whole value once per segment, because the
  // search for "=" was not bounded by the segment it belonged to.
  const cases = [
    ['Content-Type', (n) => 'multipart/form-data;F\t' + '=\t;R\t'.repeat(n / 6), (s) => parseBoundary(s)],
    ['cookie header', (n) => 'a;'.repeat(n / 2), (s) => { const c = { req: { headers: { cookie: s } } }; R.cookies(c); }],
    ['form body', (n) => 'a&'.repeat(n / 2), (s) => body.inspectPairs(guard, newCtx(), s, LOC.BODY, guard.cfg.limits)]
  ];
  try {
    for (const [name, build, run] of cases) {
      for (const n of [8192, 65536]) {
        const ms = time(() => run(build(n)));
        // Linear work on 64 kB is well under this; the quadratic and exponential forms were
        // hundreds of milliseconds to many seconds.
        if (ms > 150) slow.push(name + ' ' + ms.toFixed(0) + ' ms on ' + n + ' bytes');
      }
    }
  } finally { guard.close(); }
  assert.deepEqual(slow, []);
});

test('a Content-Type that cannot be a boundary is refused without being explored', () => {
  // The grammar this replaces was a repeated group of optional-whitespace parts, which a regex
  // engine explores exponentially: 163 characters took eleven seconds.
  const ms = time(() => parseBoundary('MULTIPART/FORM-DATA;F\t' + '=\t;R\t'.repeat(40) + '"'));
  assert.ok(ms < budget(50), ms.toFixed(0) + ' ms on a 223-character Content-Type');
  assert.equal(parseBoundary('multipart/form-data; boundary=abc').boundary, 'abc');
  assert.equal(parseBoundary('multipart/form-data; boundary="a-b"; charset=utf-8').boundary, 'a-b');
  assert.ok(parseBoundary('multipart/form-data; boundary=a; boundary=b').error);
});

test('normalisation is linear in the input length', () => {
  const build = (n) => '%25'.repeat(n) + '&amp;'.repeat(n) + '\\u0041'.repeat(n) + '%c0%ae'.repeat(n);
  const small = time(() => normalize(build(2000), false));
  const large = time(() => normalize(build(20000), false));
  // Ten times the input may take a good deal more than ten times as long on a busy machine, but not a hundred times.
  assert.ok(large < Math.max(budget(50), small * 100), 'small ' + small.toFixed(2) + ' ms, large ' + large.toFixed(2) + ' ms');
});

test('patterns outside the rule set are linear too', () => {
  const llm = require('../lib/llm');
  const { LEAK_RE } = require('../lib/response');
  const scanner = require('../lib/scanner');
  const atoms = ['a', '1', ' ', '\t', '\n', '\r', "'", '"', '(', ')', '{', '<', '=', ';', ':', ',', '.', '/', '\\', '-', '&', '|', '%', '$', '#', '@', '!', '?'];
  const words = ['ignore ', 'you are now ', 'system: ', '\n  at ', '\n    at Object.a (/x', 'at Object (/', '![a](http://x/?', '-----BEGIN PRIVATE KEY-----', 'Bearer ', 'eyJ', 'sk-', 'https://a:b', '/.env', '/wp-', 'sqlmap'];
  const units = atoms.concat(words);
  for (const a of atoms) for (const b of ['\n', ' ', 'a', '.', '/', ':']) if (a !== b) units.push(a + b);
  // Each of these drove a pattern into quadratic backtracking: a character that is both a valid
  // start and valid filler for the run that follows it. They are listed by name so that a rule
  // written with the same shape is caught here rather than in production.
  units.push('url(', '<https://', '-eyJ', 'eyJ-', '-----BEGIN PRIVATE KEY-----', '![', '\u2028', '\u2028location:', 'location:\u2028');
  const slow = [];
  const run = (name, limit, fn) => {
    const allowed = budget(limit);
    for (const u of units) {
      const input = u.repeat(Math.ceil(65536 / u.length)).slice(0, 65536);
      const ms = time(() => fn(input));
      if (ms > allowed) slow.push(name + ' ' + ms.toFixed(0) + ' ms on repeated ' + JSON.stringify(u) + ' (budget ' + allowed.toFixed(0) + ' ms)');
    }
  };
  run('leak guard', 200, (s) => LEAK_RE.test(s));
  run('llm.scanInput', 400, (s) => llm.scanInput(s));
  run('llm.scanOutput', 600, (s) => llm.scanOutput(s));
  run('llm.sanitizeInput', 200, (s) => llm.sanitizeInput(s));
  run('scanner path', 100, (s) => scanner.scannerPath(s.slice(0, 4096), scanner.compileExtensions(scanner.DEFAULT_SCRIPT_EXTENSIONS)));
  run('scanner user agent', 100, (s) => { scanner.attackTool(s.slice(0, 8192)); scanner.aiCrawler(s.slice(0, 8192)); });
  run('llm.findSecrets', 400, (s) => require('../lib/llm/secrets').findSecrets(s, 20));
  assert.deepEqual(slow, []);
});
