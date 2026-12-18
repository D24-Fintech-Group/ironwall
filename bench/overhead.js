'use strict';

// Measures what ironwall costs.
//
//   Part A  CPU time ironwall itself spends per request, measured in-process on synthetic
//           request objects (no network), for typical request shapes.
//   Part B  End-to-end throughput and latency of a real HTTP server that does no work of its
//           own, with and without ironwall, loaded over keep-alive connections from this process.
//           This is the worst case: every microsecond added is visible.
//   Part C  The same with a handler that waits 5 ms per request, as an application does that
//           talks to a database.
//
// Usage: node bench/overhead.js [seconds-per-run]    (default 4)
// Numbers depend on the machine; the point is the difference between the columns.

const http = require('http');
const { Readable } = require('stream');
const { fork } = require('child_process');
const { performance } = require('perf_hooks');

const SECONDS = Number(process.argv[2] || 4);

// Everything that counts requests, rows or sign-ins per client is off, and nothing is learned to
// disk: the whole load comes from one address, which every quota in the package is built to stop.
// What is measured here is the work a request costs, not the quotas.
// `runtime: false` keeps this the request filter on its own: the runtime guards come with a
// firewall now, and what they cost belongs to the operation they wrap (an fs call, a command,
// an outbound request), not to a request that makes none.
const BENCH_OPTIONS = {
  log: false, rateLimit: false, authLimit: false, probeLimit: false,
  api: { bulk: { rows: 1000000000 }, enumeration: { windowMs: 1000 } },
  agentguard: { downloads: { files: 1000000 }, exports: { max: 1000000 } },
  learn: { persist: false }, runtime: false
};
const BROWSER_HEADERS = {
  host: 'shop.example.com',
  connection: 'keep-alive',
  'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
  'accept-language': 'en-GB,en;q=0.9',
  'accept-encoding': 'gzip, deflate, br, zstd',
  'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
  'sec-fetch-site': 'same-origin',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-dest': 'document',
  referer: 'https://shop.example.com/products?category=books',
  cookie: 'sessionid=8f14e45fceea167a5a36dedd4bea2543; theme=dark; _ga=GA1.2.1234567890.1765950000; consent=yes'
};
const JSON_BODY = JSON.stringify({ customer: { name: 'Ada Lovelace', email: 'ada@example.com', phone: '+44 20 7946 0958' }, items: Array.from({ length: 8 }, (_, i) => ({ sku: 'SKU-' + (1000 + i), qty: 1 + (i % 3), note: 'Gift wrap, please' })), shipping: { line1: '12 St James\'s Square', city: 'London', postcode: 'SW1Y 4JH' }, comment: 'Please deliver after 5pm. Thanks!' });
const SCENARIOS = [
  { name: 'GET, no query, browser headers', method: 'GET', path: '/products/widget-42' },
  { name: 'GET, 4 query parameters', method: 'GET', path: '/search?q=blue+running+shoes&sort=price&page=2&size=10' },
  { name: 'POST JSON, ' + JSON_BODY.length + ' bytes', method: 'POST', path: '/api/orders', body: JSON_BODY, type: 'application/json' },
  { name: 'POST form, 5 fields', method: 'POST', path: '/account/profile', body: 'name=Ada+Lovelace&email=ada%40example.com&city=London&newsletter=on&bio=Mathematician+and+writer', type: 'application/x-www-form-urlencoded' }
];

// ---------------------------------------------------------------------------------------------
// Child process: the server under test
// ---------------------------------------------------------------------------------------------
if (process.argv[2] === '--server') {
  const variant = process.argv[3];
  const workMs = Number(process.argv[4] || 0);
  // "burn30" is the unprotected server plus 30 microseconds of pure computation per request. It is the yardstick
  // for the other rows: it shows what a known amount of extra work looks like on this machine.
  const burnMs = variant === 'burn30' ? 0.030 : 0;
  const handler = (req, res) => {
    const send = () => {
      if (burnMs > 0) { const until = performance.now() + burnMs; while (performance.now() < until) { /* burn */ } }
      res.setHeader('content-type', 'application/json'); res.end('{"ok":true,"items":[1,2,3]}');
    };
    const done = workMs > 0 ? () => setTimeout(send, workMs) : send;
    if (req.method === 'GET') { done(); return; }
    let n = 0;
    req.on('data', (c) => { n += c.length; });
    req.on('end', done);
  };
  const server = http.createServer(handler);
  if (variant !== 'baseline' && variant !== 'burn30') {
    const ironwall = require('..');
    const wall = ironwall(BENCH_OPTIONS);
    if (variant === 'guards') { wall.protectDb({ query() {} }); wall.protectShell(); wall.protectFs(); wall.protectOutbound(); }
    wall.attach(server);
  }
  let served = 0;
  server.on('request', () => { served++; });
  process.on('message', (m) => { if (m === 'cpu') { const u = process.cpuUsage(); process.send({ cpu: u.user + u.system, served }); } });
  server.listen(0, '127.0.0.1', () => process.send({ port: server.address().port }));
  return;
}

// ---------------------------------------------------------------------------------------------
// Part A: CPU time per request, in-process
// ---------------------------------------------------------------------------------------------
function syntheticRequest(s) {
  const req = new Readable({ read() {} });
  req.method = s.method;
  req.url = s.path;
  req.httpVersionMajor = 1; req.httpVersionMinor = 1;
  req.headers = Object.assign({}, BROWSER_HEADERS);
  if (s.body) { req.headers['content-type'] = s.type; req.headers['content-length'] = String(Buffer.byteLength(s.body)); }
  req.rawHeaders = [];
  for (const k of Object.keys(req.headers)) req.rawHeaders.push(k, req.headers[k]);
  req.socket = { remoteAddress: '203.0.113.10', encrypted: true };
  req.complete = true;
  return req;
}

/**
 * @param {Function} [onEnd] called when the response is finished, by the application or by a
 *   refusal: a request the firewall answers itself is still a request that has been handled.
 */
function syntheticResponse(onEnd) {
  const headers = new Map();
  return {
    statusCode: 200, headersSent: false, writableEnded: false, destroyed: false,
    setHeader(k, v) { headers.set(k.toLowerCase(), v); }, getHeader(k) { return headers.get(k.toLowerCase()); },
    getHeaderNames() { return Array.from(headers.keys()); }, removeHeader(k) { headers.delete(k.toLowerCase()); },
    writeHead() { this.headersSent = true; return this; }, write() { return true; },
    end() { if (!this.headersSent) this.writeHead(this.statusCode); this.writableEnded = true; if (onEnd !== undefined) onEnd(); return this; },
    on() {}, once() {}
  };
}

async function cpuPerRequest(wall, s, iterations) {
  const body = s.body ? Buffer.from(s.body) : null;
  let refused = 0;
  const one = () => new Promise((resolve) => {
    let settled = false;
    let byApp = false;
    const done = () => { if (!settled) { settled = true; resolve(); } };
    const req = syntheticRequest(s);
    // A request the firewall answers itself never reaches the application, and the promise would
    // never settle; it is still a request that was handled, so it is counted and reported.
    const res = syntheticResponse(() => { if (!byApp) refused++; done(); });
    if (body) { req.push(body); req.push(null); }
    wall(req, res, () => {
      const finish = () => { byApp = true; res.setHeader('content-type', 'application/json'); res.end('{}'); done(); };
      if (body) { req.on('data', () => {}); req.on('end', finish); } else finish();
    });
  });
  // The same loop without ironwall gives the cost of the harness itself, which is subtracted.
  const bare = () => new Promise((resolve) => {
    const req = syntheticRequest(s);
    const res = syntheticResponse();
    if (body) { req.push(body); req.push(null); }
    const finish = () => { res.setHeader('content-type', 'application/json'); res.end('{}'); resolve(); };
    if (body) { req.on('data', () => {}); req.on('end', finish); } else finish();
  });
  for (let i = 0; i < 3000; i++) { await one(); await bare(); } // warm-up
  let t = performance.now();
  for (let i = 0; i < iterations; i++) await bare();
  const base = (performance.now() - t) / iterations;
  t = performance.now();
  for (let i = 0; i < iterations; i++) await one();
  const withWall = (performance.now() - t) / iterations;
  if (refused > 0) console.log('    (' + refused + ' of ' + (2 * iterations + 3000) + ' were answered by the firewall itself)');
  return Math.max(0, withWall - base) * 1000; // microseconds
}

// ---------------------------------------------------------------------------------------------
// Part B: end-to-end load
// ---------------------------------------------------------------------------------------------
function startServer(variant, workMs) {
  return new Promise((resolve) => {
    const child = fork(__filename, ['--server', variant, String(workMs || 0)], { stdio: ['ignore', 'inherit', 'inherit', 'ipc'] });
    child.once('message', (m) => resolve({
      port: m.port,
      stop: () => child.kill(),
      // CPU time the server process has used so far (microseconds) and the requests it has served
      cpu: () => new Promise((res) => { child.once('message', res); child.send('cpu'); })
    }));
  });
}

function load(port, s, seconds, connections) {
  return new Promise((resolve) => {
    const agent = new http.Agent({ keepAlive: true, maxSockets: connections });
    const headers = Object.assign({}, BROWSER_HEADERS);
    if (s.body) { headers['content-type'] = s.type; headers['content-length'] = Buffer.byteLength(s.body); }
    const latencies = [];
    let done = 0;
    let errors = 0;
    let running = connections;
    const end = performance.now() + seconds * 1000;
    const fire = () => {
      if (performance.now() >= end) { if (--running === 0) { agent.destroy(); finish(); } return; }
      const t = performance.now();
      const req = http.request({ host: '127.0.0.1', port, method: s.method, path: s.path, headers, agent }, (res) => {
        if (res.statusCode !== 200) errors++;
        res.resume();
        res.on('end', () => { latencies.push(performance.now() - t); done++; fire(); });
      });
      req.on('error', () => { errors++; fire(); });
      if (s.body) req.end(s.body); else req.end();
    };
    const finish = () => {
      latencies.sort((a, b) => a - b);
      const pct = (p) => latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * p))] || 0;
      resolve({ rps: done / seconds, p50: pct(0.5), p99: pct(0.99), errors });
    };
    for (let i = 0; i < connections; i++) fire();
  });
}

(async () => {
  console.log('ironwall overhead benchmark - Node ' + process.version + ', ' + require('os').cpus().length + ' CPU cores\n');

  console.log('Part A: CPU time added per request (in-process, no network)');
  console.log('  scenario                              strict defaults   + runtime guards');
  const ironwall = require('..');
  const plain = ironwall(BENCH_OPTIONS);
  const guarded = ironwall(BENCH_OPTIONS);
  guarded.guard._enableRasp();
  const partA = [];
  for (const s of SCENARIOS) {
    const a = await cpuPerRequest(plain, s, 30000);
    const b = await cpuPerRequest(guarded, s, 30000);
    partA.push([s.name, a, b]);
    console.log('  ' + s.name.padEnd(38) + (a.toFixed(1) + ' us').padStart(12) + (b.toFixed(1) + ' us').padStart(20));
  }
  plain.close(); guarded.close();

  console.log('\nPart B: real HTTP server that does no work, 32 keep-alive connections, ' + SECONDS + ' s per run');
  console.log('  The load generator runs on the same machine, so these rows are noisy and the two processes slow');
  console.log('  each other down. "burn30" is the unprotected server plus 30 us of pure computation per request:');
  console.log('  compare the ironwall rows with it to see how much of a difference is the measurement itself.');
  console.log('  scenario                              variant      server CPU/request   requests/s    p50 ms    p99 ms');
  const partB = [];
  for (const s of SCENARIOS) {
    const rows = [];
    for (const variant of (s === SCENARIOS[2] ? ['baseline', 'ironwall', 'guards', 'burn30'] : ['baseline', 'ironwall', 'guards'])) {
      const server = await startServer(variant);
      await load(server.port, s, 0.7, 32); // warm-up
      const before = await server.cpu();
      const r = await load(server.port, s, SECONDS, 32);
      const after = await server.cpu();
      server.stop();
      r.cpu = (after.cpu - before.cpu) / Math.max(1, after.served - before.served);
      rows.push([variant, r]);
      console.log('  ' + s.name.padEnd(38) + variant.padEnd(12) + (r.cpu.toFixed(1) + ' us').padStart(19) + String(Math.round(r.rps)).padStart(13) + r.p50.toFixed(2).padStart(10) + r.p99.toFixed(2).padStart(10) + (r.errors ? '   errors: ' + r.errors : ''));
    }
    partB.push([s.name, rows]);
    const base = rows[0][1];
    console.log('  ' + ''.padEnd(38) + 'added server CPU per request: ironwall ' + (rows[1][1].cpu - base.cpu).toFixed(1) + ' us, with runtime guards ' + (rows[2][1].cpu - base.cpu).toFixed(1) + ' us' +
      (rows[3] ? '; the 30 us yardstick measures as ' + (rows[3][1].cpu - base.cpu).toFixed(1) + ' us' : '') + '\n');
  }
  console.log('Part C: handler that waits 5 ms per request (a database round trip), 32 keep-alive connections, ' + SECONDS + ' s per run');
  console.log('  scenario                              variant      server CPU/request   requests/s    p50 ms    p99 ms');
  for (const s of [SCENARIOS[1], SCENARIOS[2]]) {
    const rows = [];
    for (const variant of ['baseline', 'ironwall']) {
      const server = await startServer(variant, 5);
      await load(server.port, s, 0.7, 32);
      const before = await server.cpu();
      const r = await load(server.port, s, SECONDS, 32);
      const after = await server.cpu();
      server.stop();
      r.cpu = (after.cpu - before.cpu) / Math.max(1, after.served - before.served);
      rows.push(r);
      console.log('  ' + s.name.padEnd(38) + variant.padEnd(12) + (r.cpu.toFixed(1) + ' us').padStart(19) + String(Math.round(r.rps)).padStart(13) + r.p50.toFixed(2).padStart(10) + r.p99.toFixed(2).padStart(10) + (r.errors ? '   errors: ' + r.errors : ''));
    }
    const added = rows[1].p50 - rows[0].p50;
    console.log('  ' + ''.padEnd(38) + 'requests/s: ' + (100 * (rows[1].rps / rows[0].rps - 1)).toFixed(1) + '%; median latency: ' + (Math.abs(added) < 0.005 ? '0.00' : (added > 0 ? '+' : '') + added.toFixed(2)) + ' ms\n');
  }
  if (process.argv.includes('--json')) console.log(JSON.stringify({ node: process.version, partA, partB }));
})().catch((e) => { console.error(e); process.exit(1); });
