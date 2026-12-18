'use strict';

// Every option and every call shown in the documentation has to exist and be accepted. A
// configuration example that throws is worse than no example, and the only way to keep them
// honest is to run them.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ironwall = require('..');

const ROOT = path.join(__dirname, '..');

test('every option block in docs/MODULES.md is accepted', () => {
  const options = [
    { real: { prose: ['comment', 'body.message', 'POST /support/:id/notes text'], relax: { 'query.q': ['sqli'] }, passwordFields: ['secret_answer'], conventions: ['strapi'], healthPaths: ['/internal/alive'] } },
    { auth: { signIn: { failures: 5, accountClients: 5, windowMs: 900000 }, spraying: { accounts: 6 }, stuffing: { accounts: 10, successRate: 0.1 }, tokens: { keyIds: ['prod-2026-01'] } } },
    { web: { maxHeaderBytes: 32768, maxCompressionRatio: 100, credentialedCache: true, permissionsPolicy: 'camera=(), geolocation=()' } },
    { api: { maxPageSize: 1000, maxOffset: 100000, bulk: { rows: 50000, windowMs: 300000 }, batch: { maxItems: 100, itemsPerMinute: 1000, authorize: () => true } } },
    { agentguard: { flagScore: 100, flagRefusals: 25, downloads: { files: 200, window: 600000, concurrent: 6 }, exports: { max: 20 }, bait: true } },
    { learn: { persist: false } },
    { learn: { dir: '/tmp/ironwall-doc-test' } },
    { learn: { apply: true, persist: false } },
    { obs: { service: 'checkout-api', audit: { file: '/tmp/ironwall-doc-test.jsonl' }, sample: 1 } },
    { routes: [{ path: '/v1/withdrawals', tier: 'critical' }], rules: { modes: { 'web.csp-weak': 'off' } }, stepUp: () => undefined }
  ];
  for (const opts of options) {
    const wall = ironwall(Object.assign({ log: false }, opts));
    try {
      assert.equal(typeof wall.report, 'function');
    } finally {
      wall.close();
    }
  }
});

test('every call shown in the documentation exists', () => {
  const wall = ironwall({ log: false, learn: { persist: false } });
  try {
    const calls = [
      () => wall.policy.state('sqli.union-select'),
      () => wall.policy.move('api.page-size', 'learn', 'too noisy for now'),
      () => wall.policy.restore('api.page-size'),
      () => wall.report(),
      () => wall.real.report(),
      () => wall.web.findings(),
      () => wall.obs.metrics(),
      () => wall.obs.prometheus(),
      () => wall.obs.incidents(),
      () => wall.obs.verify(),
      () => wall.learn.decisions(),
      () => wall.reporting.coverage(),
      () => wall.agentguard.session('run-42', { steps: 50, tools: 20, usd: 2 }),
      () => ironwall.safe.shellArg('a b'),
      () => ironwall.safe.safeMerge({ a: 1 }, { b: 2 })
    ];
    for (const call of calls) assert.doesNotThrow(call, String(call));
  } finally {
    wall.close();
  }
});

test('the documentation carries no placeholder and no dead link', () => {
  const files = ['README.md', 'docs/MODULES.md', 'docs/CONFIGURATION.md', 'docs/LIMITATIONS.md',
    'docs/TEST-RESULTS.md', 'docs/THREAT-COVERAGE.md', 'CHANGELOG.md', 'SECURITY.md'];
  for (const file of files) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.ok(!/\bTODO\b|\bTBD\b|placeholder: |FIXME/i.test(text), file + ' still has a placeholder');
    for (const m of text.matchAll(/]\((?!https?:|#)([^)#]+)(?:#[^)]*)?\)/g)) {
      const target = path.join(ROOT, path.dirname(file), m[1]);
      assert.ok(fs.existsSync(target), file + ' links to ' + m[1] + ', which does not exist');
    }
  }
});

test('the version is the same everywhere', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(ironwall.version, pkg.version);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.ok(changelog.includes('## ' + pkg.version) || changelog.includes('## [' + pkg.version + ']'),
    'CHANGELOG.md has no entry for ' + pkg.version);
});
