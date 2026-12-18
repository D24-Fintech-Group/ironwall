'use strict';

/**
 * Errors that travel out of application code.
 *
 * Two promises are tested here. A refusal from a runtime guard that the application does not catch
 * must answer the request with 403 and must not end the process, however the application is
 * written: an attacker must not be able to turn a blocked attack into a crash. And an error that is
 * the application's own must not be swallowed or relabelled: it travels on as it would without ironwall.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const ironwall = require('..');
const { listen, close, request } = require('./helpers/http');

let WebSocket = null;
try { WebSocket = require('ws'); } catch (_) { WebSocket = null; }

const enc = encodeURIComponent;
const BASE = fs.mkdtempSync(path.join(os.tmpdir(), 'ironwall-uncaught-'));
fs.writeFileSync(path.join(BASE, 'hello.txt'), 'hello');
test.after(() => fs.rmSync(BASE, { recursive: true, force: true }));

/** A plain server whose handlers call guarded synchronous operations without any try/catch. */
async function app() {
  const events = [];
  const faults = [];
  // The pattern rules for these classes are off, so that only the runtime guard stands in the way.
  const wall = ironwall({ log: (e) => events.push(e), rateLimit: false, scanner: false, rules: { disable: ['trav', 'lfi'] } });
  wall.on('fault', (f) => faults.push(f));
  wall.protectFs();
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/safe-path') {
      res.end(wall.safePath(BASE, url.searchParams.get('name')));
      return;
    }
    if (url.pathname === '/swallow') {
      // Catches the refusal and then never answers.
      try { res.end(fs.readFileSync(BASE + '/' + url.searchParams.get('name'), 'utf8')); } catch (_) { /* ignored */ }
      return;
    }
    if (url.pathname === '/swallow-safe-path') {
      try { res.end(wall.safePath(BASE, url.searchParams.get('name'))); } catch (e) { if (e.reason === 'path.reserved-name') { res.statusCode = 400; res.end('bad name'); } }
      return;
    }
    if (url.pathname === '/carry-on') {
      // Catches the refusal and answers as if nothing had happened.
      let text = 'fallback';
      try { text = fs.readFileSync(BASE + '/' + url.searchParams.get('name'), 'utf8'); } catch (_) { /* ignored */ }
      res.end(text);
      return;
    }
    if (req.method === 'POST') {
      let body = '';
      req.on('data', (d) => { body += d; });
      req.on('end', () => res.end(fs.readFileSync(path.join(BASE, JSON.parse(body).name), 'utf8')));
      return;
    }
    res.end(fs.readFileSync(BASE + '/' + url.searchParams.get('name'), 'utf8'));
  });
  wall.attach(server);
  const port = await listen(server);
  return { port, events, faults, stop: async () => { wall.close(); await close(server); } };
}

test('an uncaught refusal in the request listener is answered with 403', async () => {
  const a = await app();
  try {
    assert.equal((await request(a.port, { path: '/?name=hello.txt' })).body, 'hello');
    const r = await request(a.port, { path: '/?name=' + enc('../../../../etc/hostname') });
    assert.equal(r.status, 403);
    assert.equal(a.events.filter((e) => e.action === 'block').map((e) => e.reason).join(), 'path.traversal');
    assert.equal(a.faults.length, 0, 'a refusal is not an internal error');
    assert.equal(a.events.filter((e) => e.action === 'warning').length, 0);
    assert.equal((await request(a.port, { path: '/?name=hello.txt' })).status, 200, 'the server keeps serving');
  } finally { await a.stop(); }
});

test('an uncaught refusal in a request event listener is answered with 403', async () => {
  const a = await app();
  try {
    assert.equal((await request(a.port, { body: { name: 'hello.txt' } })).body, 'hello');
    const r = await request(a.port, { body: { name: '../../../../etc/hostname' } });
    assert.equal(r.status, 403);
    assert.equal(a.faults.length, 0);
    assert.equal((await request(a.port, { body: { name: 'hello.txt' } })).status, 200);
  } finally { await a.stop(); }
});

test('an uncaught refusal from safePath() is answered with 403', async () => {
  const a = await app();
  try {
    assert.equal((await request(a.port, { path: '/safe-path?name=hello.txt' })).body, path.join(BASE, 'hello.txt'));
    const r = await request(a.port, { path: '/safe-path?name=' + enc('../secret') });
    assert.equal(r.status, 403);
    assert.equal(a.events.filter((e) => e.action === 'block').length, 1);
    assert.equal(a.faults.length, 0);
  } finally { await a.stop(); }
});

test('a refusal the application catches and ignores is still answered with 403', async () => {
  const a = await app();
  try {
    const evil = enc('../../../../etc/hostname');
    assert.equal((await request(a.port, { path: '/swallow?name=' + evil })).status, 403, 'handler never answered');
    const carried = await request(a.port, { path: '/carry-on?name=' + evil });
    assert.equal(carried.status, 403, 'handler answered 200 with a fallback');
    assert.doesNotMatch(carried.body, /fallback/);
    assert.equal((await request(a.port, { path: '/carry-on?name=hello.txt' })).body, 'hello');
    assert.equal(a.faults.length, 0);
  } finally { await a.stop(); }
});

test('safePath() reports an attempt to leave the directory even when the application catches the error', async () => {
  const a = await app();
  try {
    const r = await request(a.port, { path: '/swallow-safe-path?name=' + enc('../../secret') });
    assert.equal(r.status, 403);
    assert.deepEqual(a.events.filter((e) => e.action === 'block').map((e) => e.reason), ['path.traversal']);
    // A name that is merely unusable is not an attack: the application answers it itself.
    const odd = await request(a.port, { path: '/swallow-safe-path?name=' + enc('con.txt') });
    assert.equal(odd.status, 400);
    assert.equal(a.events.filter((e) => e.action === 'block').length, 1);
  } finally { await a.stop(); }
});

test('an uncaught refusal in a WebSocket message listener closes the socket, not the process', { skip: WebSocket === null ? 'the "ws" package is not installed' : false }, async () => {
  const wall = ironwall({ log: false, rateLimit: false, scanner: false, rules: { disable: ['trav', 'lfi'] } });
  wall.protectFs();
  const server = http.createServer((req, res) => res.end('ok'));
  const wss = wall.ws(new WebSocket.Server({ server }));
  wall.attach(server);
  wss.on('connection', (ws) => ws.on('message', (data) => ws.send(fs.readFileSync(BASE + '/' + JSON.parse(data.toString()).name, 'utf8'))));
  const port = await listen(server);
  try {
    const ws = new WebSocket('ws://127.0.0.1:' + port + '/');
    const seen = { messages: [], closed: null };
    ws.on('message', (d) => seen.messages.push(d.toString()));
    await new Promise((resolve, reject) => { ws.on('open', resolve); ws.on('error', reject); });
    ws.send(JSON.stringify({ name: 'hello.txt' }));
    ws.send(JSON.stringify({ name: '../../../../etc/hostname' }));
    seen.closed = await new Promise((resolve) => ws.on('close', (code) => resolve(code)));
    assert.deepEqual(seen.messages, ['hello']);
    assert.equal(seen.closed, 1008);
    assert.equal((await request(port, {})).status, 200, 'the server keeps serving');
  } finally { wall.close(); for (const c of wss.clients) c.terminate(); await close(server); }
});

/** Run a small server in a child process, send it one request, report how the child ended. */
function crashProbe(source, requestPath) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['-e', source], { stdio: ['ignore', 'pipe', 'pipe'], env: Object.assign({}, process.env, { IRONWALL_ROOT: path.join(__dirname, '..') }) });
    let out = '';
    let err = '';
    let answered = null;
    child.stderr.on('data', (d) => { err += d; });
    child.stdout.on('data', (d) => {
      out += d;
      const m = /PORT (\d+)/.exec(out);
      if (m && answered === null) {
        answered = 'pending';
        const req = http.get({ host: '127.0.0.1', port: Number(m[1]), path: requestPath, agent: false }, (res) => { answered = res.statusCode; res.resume(); });
        req.on('error', () => { answered = 'connection closed'; });
      }
    });
    const timer = setTimeout(() => { child.kill(); }, 5000);
    child.on('error', reject);
    child.on('exit', (code, signal) => { clearTimeout(timer); resolve({ code, signal, stderr: err, answered }); });
  });
}

test('an error thrown by the application itself is not swallowed', async () => {
  const source = `
    const http = require('http');
    const ironwall = require(process.env.IRONWALL_ROOT);
    const wall = ironwall({ log: (e) => console.error('IRONWALL-LOG ' + JSON.stringify(e)) });
    wall.on('fault', () => console.error('IRONWALL-FAULT'));
    const server = http.createServer((req, res) => { if (req.url === '/boom') throw new Error('application bug'); res.end('ok'); });
    wall.attach(server);
    server.listen(0, '127.0.0.1', () => console.log('PORT ' + server.address().port));
    setTimeout(() => process.exit(0), 3000).unref();
  `;
  const r = await crashProbe(source, '/boom');
  // Without ironwall this handler ends the process with an uncaught exception. It must do the same with it.
  assert.equal(r.code, 1, 'exit code ' + r.code + ' signal ' + r.signal + '\n' + r.stderr);
  assert.match(r.stderr, /Error: application bug/);
  assert.doesNotMatch(r.stderr, /IRONWALL-FAULT|internal error/, 'the application error was reported as an ironwall fault');
});

test('the same application without the error keeps running', async () => {
  const source = `
    const http = require('http');
    const ironwall = require(process.env.IRONWALL_ROOT);
    const wall = ironwall({ log: false });
    const server = http.createServer((req, res) => { res.end('ok'); setTimeout(() => process.exit(0), 50); });
    wall.attach(server);
    server.listen(0, '127.0.0.1', () => console.log('PORT ' + server.address().port));
  `;
  const r = await crashProbe(source, '/fine');
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.answered, 200);
});
