'use strict';

// The state a runtime-guard rule is in decides what it does.
//
// A guard sits at the sink, where a challenge is no longer possible: a rule in `block` state
// stops the call and refuses the request, and a rule in `learn` state is recorded with its name
// and reason while the application's answer stands. Rules whose certainty is `app` - the ones
// that cannot know whether what they saw is wrong - start in `learn`, which is what
// README.md and lib/rasp/path.js promise for `path.outside-app-root`.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const ironwall = require('..');
const { listen, close, request, multipart } = require('./helpers/http');

const QUIET = { log: false, rateLimit: false, probeLimit: false, authLimit: false, scanner: false };

test('every rule a runtime guard can raise is declared, with its own certainty', () => {
  const wall = ironwall(QUIET);
  try {
    const declared = new Map(wall.policy.rules().map((r) => [r.id, r]));
    for (const r of require('../lib/rasp/rules').concat(require('../lib/privacy/files').RULES)) {
      const d = declared.get(r.id);
      assert.ok(d !== undefined, r.id + ' is not declared, so it inherits the state of its family');
      const expected = { confirmed: 'block', strong: 'guard', app: 'learn' }[r.certainty || 'confirmed'];
      assert.equal(wall.policy.state(r.id), expected, r.id + ' starts in the wrong state');
    }
    // the family these ids share their prefix with still decides for the pattern rules in it
    assert.equal(wall.policy.state('path.absolute'), 'block');
    assert.equal(wall.policy.state('path.traversal'), 'block');
    assert.equal(wall.policy.state('path.outside-app-root'), 'learn');
    assert.equal(wall.policy.state('upload.svg-script'), 'block');
    assert.equal(wall.policy.state('upload.type-mismatch'), 'learn');
  } finally { wall.close(); }
});

test('a file read outside the application folders is recorded, and the request is answered', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iw-roots-'));
  fs.mkdirSync(path.join(dir, 'uploads'));
  fs.writeFileSync(path.join(dir, 'elsewhere.txt'), 'a file this application reads every day');
  const events = [];
  const wall = ironwall(Object.assign({}, QUIET, { log: (e) => events.push(e) }));
  // The narrowest possible roots: everything the application touches outside them is "outside".
  wall.protectFs({ roots: [path.join(dir, 'uploads')] });
  const server = http.createServer((req, res) => {
    let body;
    try { body = fs.readFileSync(path.join(dir, 'elsewhere.txt'), 'utf8'); } catch (e) { res.statusCode = 500; res.end(e.message); return; }
    res.end(body);
  });
  wall.attach(server);
  const port = await listen(server);
  try {
    const r = await request(port, { path: '/' });
    assert.equal(r.status, 200, 'the read is not refused');
    assert.match(r.body, /every day/);
    assert.ok(events.some((e) => e.reason === 'path.outside-app-root'), 'but it is reported: ' + events.map((e) => e.reason).join(', '));
    assert.ok(events.every((e) => e.action !== 'block'), 'and nothing was blocked');
  } finally { await close(server); wall.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('moving a rule to learn is honoured on a body the application is already reading', async () => {
  // A streamed body is inspected chunk by chunk, where a refusal is the only thing the firewall
  // can still do. It must do it only for a rule that is allowed to refuse.
  const events = [];
  const wall = ironwall(Object.assign({}, QUIET, {
    log: (e) => events.push(e),
    limits: { body: '1kb', upload: '1mb' },
    rules: { modes: { 'xss.*': 'learn' } }
  }));
  const server = http.createServer((req, res) => { req.resume(); req.on('end', () => res.end('ok')); });
  wall.attach(server);
  const port = await listen(server);
  try {
    const mp = multipart([
      { name: 'file', filename: 'a.bin', type: 'application/octet-stream', value: Buffer.alloc(4096, 0x20) },
      { name: 'note', value: '<script>alert(1)</script>' }
    ]);
    const r = await request(port, { path: '/upload', body: mp.body, headers: { 'content-type': mp.contentType } });
    assert.equal(r.status, 200, 'a rule in learn state does not refuse a streamed body');
    assert.ok(events.some((e) => e.reason.startsWith('xss.')), 'the finding is still reported');
    assert.ok(events.every((e) => e.action !== 'block'));
  } finally { await close(server); wall.close(); }
});

test('credential names with a prefix or in brackets are redacted', () => {
  const { redact } = require('../lib/obs/redact');
  const key = 'secret-key-for-the-hash';
  for (const text of [
    'new_password=hunter2hunter2',
    'old_password=hunter2hunter2',
    'confirm_password=hunter2hunter2',
    'user_token=abcdef123456',
    'user[password]=hunter2hunter2',
    'account.api_key=abcdef123456'
  ]) {
    const out = redact(key, text);
    assert.ok(!out.includes('hunter2hunter2') && !out.includes('abcdef123456'), 'not redacted: ' + text + ' -> ' + out);
    assert.match(out, /\[param:[0-9a-f]+\]/, 'replaced by a keyed marker: ' + out);
  }
  // a word that merely contains a credential name is not a credential
  assert.equal(redact(key, 'passwordless=true'), 'passwordless=true');
});

test('a 5xx whose headers already went out is reported even though it cannot be rewritten', async () => {
  const events = [];
  const wall = ironwall(Object.assign({}, QUIET, { log: (e) => events.push(e) }));
  const server = http.createServer((req, res) => {
    // the textbook raw-node error handler: headers first, then the stack
    res.writeHead(500, { 'content-type': 'text/plain' });
    res.end('Error: connect ECONNREFUSED\n    at Object.<anonymous> (/srv/app/node_modules/pg/lib/client.js:10:5)\n');
  });
  wall.attach(server);
  const port = await listen(server);
  try {
    const r = await request(port, { path: '/boom' });
    assert.equal(r.status, 500);
    assert.ok(events.some((e) => e.reason === 'leak.error-detail'), 'the leak is reported: ' + events.map((e) => e.reason).join(', '));
  } finally { await close(server); wall.close(); }
});
