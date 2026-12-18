'use strict';

/**
 * Memory behaviour of a protected server under sustained load.
 *
 * Two things are checked. The heap does not grow with the number of requests served, even when
 * every request carries values never seen before. And per-request objects die young: a function
 * literal assigned straight to a property (`res.end = function () {}`) is allocated in the old
 * generation by V8, and one of those per request keeps the whole request alive until the next full
 * collection - which showed up as multi-millisecond collection pauses many times per second.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { fork } = require('node:child_process');

const LIB = path.join(__dirname, '..', 'lib');

function listJs(dir) {
  const out = [];
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    if (fs.statSync(full).isDirectory()) out.push(...listJs(full));
    else if (name.endsWith('.js')) out.push(full);
  }
  return out;
}

test('no per-request function literal is assigned straight to a property', () => {
  // These run once, when a server, a client library or a socket server is set up - not per request.
  const installTime = new Set([
    'server.js:server.emit',
    'adapters/ws.js:wss.handleUpgrade',
    'adapters/ws.js:wss.emit',
    'rasp/outbound.js:mod[name]',
    'rasp/outbound.js:globalThis.fetch',
    'rasp/sql.js:client[name]',
    // One per firewall, in the module's constructor: the guard announces bans and faults itself.
    'modules/obs.js:this._onBan',
    'modules/obs.js:this._onUnban',
    'modules/obs.js:this._onFault'
  ]);
  const pattern = /([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[[\w$'"]+\])+)\s*=\s*(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/g;
  const found = [];
  for (const file of listJs(LIB)) {
    const rel = path.relative(LIB, file).split(path.sep).join('/');
    const lines = fs.readFileSync(file, 'utf8').split('\n');
    lines.forEach((line, i) => {
      if (/^\s*(?:\/\/|\*|\/\*)/.test(line)) return;
      for (const m of line.matchAll(pattern)) {
        if (m[1].startsWith('module.exports')) continue;
        if (!installTime.has(rel + ':' + m[1])) found.push(rel + ':' + (i + 1) + '  ' + m[0]);
      }
    });
  }
  assert.deepStrictEqual(found, [], 'bind the function to a name first, then assign it (see lib/response.js)');
});

function start(variant) {
  return new Promise((resolve, reject) => {
    const child = fork(path.join(__dirname, 'helpers', 'memory-server.js'), [variant], { execArgv: ['--expose-gc'], stdio: ['ignore', 'inherit', 'inherit', 'ipc'] });
    child.once('error', reject);
    child.once('message', (m) => resolve({
      port: m.port,
      stat: () => new Promise((res) => { child.once('message', res); child.send('stat'); }),
      stop: () => new Promise((res) => { child.once('exit', res); child.kill(); })
    }));
  });
}

/** `total` requests over keep-alive connections; every request has a path, query, cookie and body of its own. */
function load(port, total, connections, seed) {
  return new Promise((resolve) => {
    const agent = new http.Agent({ keepAlive: true, maxSockets: connections });
    let sent = 0;
    let ok = 0;
    let running = connections;
    const fire = () => {
      if (sent >= total) { if (--running === 0) { agent.destroy(); resolve(ok); } return; }
      const n = seed + '-' + (sent++);
      const post = sent % 2 === 0;
      const body = post ? JSON.stringify({ order: n, customer: { name: 'Customer ' + n, email: 'c' + n + '@example.com' }, items: [{ sku: 'SKU-' + n, qty: 2, note: 'note ' + n }], comment: 'Leave it with the neighbour, ref ' + n }) : '';
      const headers = { 'user-agent': 'memory-test/' + (sent % 97), accept: '*/*', cookie: 'sid=s' + n + '; theme=dark' };
      if (post) { headers['content-type'] = 'application/json'; headers['content-length'] = Buffer.byteLength(body); }
      const req = http.request({ host: '127.0.0.1', port, method: post ? 'POST' : 'GET', path: '/api/orders/' + n + '?ref=r' + n + '&page=' + (sent % 50), headers, agent }, (res) => {
        if (res.statusCode === 200) ok++;
        res.resume();
        res.on('end', fire);
      });
      req.on('error', fire);
      req.end(body);
    };
    for (let i = 0; i < connections; i++) fire();
  });
}

for (const variant of ['ironwall', 'guards']) {
  test('heap stays flat and requests die young under load (' + (variant === 'guards' ? 'with runtime guards' : 'strict defaults') + ')', async () => {
    const server = await start(variant);
    try {
      const ROUND = 12000;
      assert.strictEqual(await load(server.port, 3000, 16, 'warm'), 3000, 'every warm-up request is answered');
      const a = await server.stat();
      assert.strictEqual(await load(server.port, ROUND, 16, 'one'), ROUND);
      const b = await server.stat();
      assert.strictEqual(await load(server.port, ROUND, 16, 'two'), ROUND);
      const c = await server.stat();

      // The caches of clean values fill up during the first rounds and are bounded; after that the heap is flat.
      const growth = (c.heap - b.heap) / 1048576;
      assert.ok(growth < 4, 'heap grew by ' + growth.toFixed(1) + ' MB over ' + ROUND + ' requests (' + (b.heap / 1048576).toFixed(1) + ' -> ' + (c.heap / 1048576).toFixed(1) + ' MB)');

      // Collections forced by the measurement are already subtracted by the child process. What
      // this catches is per-request objects being kept alive: the heap assertion above is the
      // leak test, this one is its cost. An unprotected server needs none; the protection
      // modules allocate per request, which is why the bound is not one or two any more.
      const full = c.fullCollections - a.fullCollections;
      assert.ok(full <= 8, full + ' full collections during ' + (2 * ROUND) + ' requests: per-request objects are being kept alive');
    } finally {
      await server.stop();
    }
  });
}
