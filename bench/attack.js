'use strict';

/**
 * What happens when somebody really attacks the server.
 *
 *   node bench/attack.js [--seed 1] [--workers 4] [--rate 100000] [--seconds 5] [--engine]
 *
 * Four phases, all over real HTTP against a real protected server:
 *
 *   1. detection   one randomly generated attack per fresh client address, so nothing is caught
 *                  because of what another request did. This is the per-payload detection rate,
 *                  with the latency percentiles of each attack family.
 *   2. banning     one address keeps attacking, once per family: whether it is banned, and
 *                  whether an ordinary request from that address is refused afterwards.
 *   3. load        as many mixed requests per second as the machine will carry. At saturation the
 *                  percentiles are queueing, not work, so they are reported as such.
 *   4. steady      the same mixture at a load the machine carries without a queue. These are the
 *                  percentiles to quote, per family.
 *   5. false       ordinary traffic from fresh addresses: none of it may be refused or banned.
 *
 * `--engine` adds a phase 0: the same payloads scored in process, with no network, to show how
 * many values a core can judge per second.
 *
 * The payloads are generated and mutated from a seed (bench/payloads.js), so a run sends thousands
 * of distinct strings and can be repeated exactly.
 */

const http = require('http');
const { performance } = require('perf_hooks');
const { fork } = require('child_process');
const path = require('path');
const P = require('./payloads');

const args = process.argv.slice(2);
const flag = (name, dflt) => {
  const i = args.indexOf('--' + name);
  return i === -1 ? dflt : Number(args[i + 1]);
};
const SEED = flag('seed', 1);
const WORKERS = flag('workers', 4);
const RATE = flag('rate', 100000);
const SECONDS = flag('seconds', 5);
const WITH_ENGINE = args.includes('--engine');

const BROWSER = {
  'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
};

// Headers whose whole danger is that the application reads them. Removing one defuses the
// attack, so a 200 for a request that carried one is only a miss if the handler still saw it.
const DEFUSABLE = ['x-original-url', 'x-rewrite-url', 'x-original-uri', 'x-forwarded-uri',
  'x-http-method-override', 'x-http-method', 'x-method-override',
  'x-forwarded-host', 'x-original-host', 'x-host', 'x-forwarded-server'];
// The load generator names its own client address in x-forwarded-for, so that header is judged
// by whether the firewall believed the forged first hop, not by its presence.
const SPOOFABLE = 'x-forwarded-for';

/** A fresh client address, so that one request never inherits another one's history. */
function address(n) {
  return '203.0.' + ((n >> 8) & 0xff) + '.' + (n & 0xff);
}
function benignAddress(n) {
  return '198.18.' + ((n >> 8) & 0xff) + '.' + (n & 0xff);
}

// ---------------------------------------------------------------------------------------------
// The server under test
// ---------------------------------------------------------------------------------------------
if (args[0] === '--server') {
  const ironwall = require('..');
  const wall = ironwall({
    log: false,
    // The load generator is on the loopback interface and names the client it is pretending to be.
    trustProxy: ['127.0.0.1'],
    // Every real deployment knows the names it answers to; without this a forged Host cannot be
    // told from a legitimate one, and the host-poisoning payloads would be unanswerable.
    allowedHosts: ['127.0.0.1', 'localhost'],
    learn: { persist: false },
    // The request filter on its own: this benchmark measures what the filter sees of an attack,
    // and the application under test hands no request value to a shell, a file or a socket.
    runtime: false,
    llm: { routes: ['/chat'] }
  });
  const server = http.createServer((req, res) => {
    let n = 0;
    req.on('data', (c) => { n += c.length; });
    req.on('end', () => {
      let survived = false;
      for (let i = 0; i < DEFUSABLE.length; i++) {
        if (req.headers[DEFUSABLE[i]] !== undefined) { survived = true; break; }
      }
      // The generator names the one address it is pretending to be on every request, which is not
      // an attack. A chain is: it only succeeded if the firewall settled on its first entry, the
      // one an attacker would put there, rather than on the address that really sent the request.
      const xff = req.headers['x-forwarded-for'];
      if (!survived && xff !== undefined && xff.indexOf(',') !== -1) {
        survived = wall.info(req).ip === xff.slice(0, xff.indexOf(',')).trim();
      }
      if (survived) res.setHeader('x-attack-survived', '1');
      res.setHeader('content-type', 'application/json');
      res.end('{"ok":true,"read":' + n + '}');
    });
    if (req.method === 'GET' || req.method === 'HEAD') req.resume();
  });
  wall.attach(server);
  process.on('message', (m) => {
    if (m === 'stats') process.send({ stats: wall.stats(), bans: wall.bans().length, banned: wall.bans().slice(0, 5).map((b) => b.key + ' (' + b.reason + ')') });
    else if (m && m.banned) process.send({ isBanned: wall.isBanned(m.banned) });
    else if (m === 'reset') { for (const b of wall.bans()) wall.unban(b.key); process.send({ reset: true }); }
  });
  // A driver that is interrupted takes its children with it: without this the forked server keeps
  // a port open and a guard alive long after the run that started it has gone.
  process.on('disconnect', () => process.exit(0));
  server.listen(0, '127.0.0.1', () => process.send({ port: server.address().port }));
  return;
}

// ---------------------------------------------------------------------------------------------
// A load worker: builds requests from the generator and reports what came back
// ---------------------------------------------------------------------------------------------
if (args[0] === '--worker') {
  const port = Number(args[1]);
  const seed = Number(args[2]);
  const r = P.rng(seed);
  const agent = new http.Agent({ keepAlive: true, maxSockets: 512 });
  // A load generator that dies silently turns into a driver that waits for ever.
  process.on('uncaughtException', (e) => { process.send({ fatal: String(e && e.message) }); process.exit(1); });
  let stop = false;
  const result = { sent: 0, latencies: [], byFamily: new Map(), errors: 0 };

  const record = (family, status, ms, failed, survived, unsendable) => {
    let e = result.byFamily.get(family);
    if (e === undefined) { e = { sent: 0, refused: 0, allowed: 0, defused: 0, skipped: 0, errors: 0, statuses: {}, lat: [] }; result.byFamily.set(family, e); }
    if (unsendable) { e.skipped++; return; }
    e.sent++;
    if (failed) { e.errors++; return; }
    if (status === 200) { if (survived === false) e.defused++; else e.allowed++; } else e.refused++;
    e.statuses[status] = (e.statuses[status] || 0) + 1;
    // Per family, so that one slow shape cannot hide behind the others in the overall percentiles.
    if (e.lat.length < 30000) e.lat.push(ms);
    if (result.latencies.length < 200000) result.latencies.push(ms);
  };

  /** Build one request: a family, a client address, and where the payload goes. */
  function build(opts) {
    const family = opts.family || P.pick(r, opts.families);
    const ip = opts.ip !== undefined ? opts.ip : (family === 'benign' ? benignAddress(P.int(r, 60000)) : address(opts.offset + P.int(r, 60000)));
    const headers = Object.assign({}, BROWSER, { 'x-forwarded-for': ip });
    let method = 'GET';
    let pathname = '/api/items';
    let body = null;

    if (family === 'key' || family === 'header' || family === 'csrf') {
      const spec = family === 'key' ? P.keyAttack(r) : (family === 'header' ? P.headerAttack(r) : P.csrfAttack(r));
      if (spec.header) headers[spec.header] = spec.value;
      if (spec.headers) Object.assign(headers, spec.headers);
      if (family === 'csrf') { method = 'POST'; pathname = '/account/email'; body = '{"email":"x@example.com"}'; headers['content-type'] = 'application/json'; }
      if (spec.body !== undefined) { method = 'POST'; body = spec.body; }
      const dangerous = DEFUSABLE.some((n) => headers[n] !== undefined) ||
        (spec.headers !== undefined && spec.headers[SPOOFABLE] !== undefined);
      return { family, ip, method, path: pathname, headers, body, dangerous };
    }

    const def = P.VALUE_FAMILIES.find((f) => f.name === family);
    const value = def.make(r);
    const where = P.pick(r, ['query', 'json', 'form', 'path', 'header', 'cookie']);
    if (def.json || typeof value === 'object') {
      method = 'POST';
      headers['content-type'] = 'application/json';
      body = JSON.stringify(typeof value === 'object' ? value : { q: value });
      return { family, ip, method, path: '/api/login', headers, body };
    }
    if (where === 'query') return { family, ip, method: 'GET', path: '/search?q=' + encodeURIComponent(value), headers, body: null };
    if (where === 'path') return { family, ip, method: 'GET', path: '/files/' + encodeURIComponent(value).slice(0, 900), headers, body: null };
    if (where === 'header') { headers['x-filter'] = value.replace(/[\r\n]/g, ' ').slice(0, 900); return { family, ip, method: 'GET', path: '/api/items', headers, body: null }; }
    if (where === 'cookie') { headers.cookie = 'pref=' + encodeURIComponent(value).slice(0, 900); return { family, ip, method: 'GET', path: '/api/items', headers, body: null }; }
    if (where === 'form') {
      headers['content-type'] = 'application/x-www-form-urlencoded';
      return { family, ip, method: 'POST', path: '/account/profile', headers, body: 'q=' + encodeURIComponent(value) };
    }
    headers['content-type'] = 'application/json';
    return { family, ip, method: 'POST', path: '/api/comments', headers, body: JSON.stringify({ comment: value }) };
  }

  // Node's HTTP client refuses to send a header value with a control character in it, so a
  // header-injection payload is folded into a single line here. The split itself is a protocol
  // attack and is covered by the smuggling rows of the test suite, which write raw bytes.
  function sendable(headers) {
    const out = {};
    let mangled = false;
    // Node accepts \t and printable Latin-1 in a header value and throws on anything else.
    for (const [k, v] of Object.entries(headers)) {
      const raw = String(v);
      const safe = raw.replace(/[^\t\x20-\x7e]+/g, ' ').slice(0, 7000);
      if (safe !== raw) mangled = true;
      out[k] = safe;
    }
    return { headers: out, mangled };
  }

  function one(spec, done) {
    const built = sendable(spec.headers);
    const headers = built.headers;
    // A payload whose control characters Node's client refuses to put on the wire is not an attack
    // this server ever saw. The header split itself is covered by the smuggling tests, which write
    // raw bytes; counting it here as a miss would understate what the firewall did.
    if (built.mangled) { record(spec.family, 0, 0, false, undefined, true); result.sent++; done(); return; }
    if (spec.body !== null && spec.body !== undefined) headers['content-length'] = String(Buffer.byteLength(spec.body));
    const t = performance.now();
    const req = http.request({ host: '127.0.0.1', port, method: spec.method, path: spec.path, headers, agent }, (res) => {
      res.resume();
      // Only a request that carried one of those headers can be defused by having it removed.
      const defused = spec.dangerous === true && res.headers['x-attack-survived'] === undefined ? false : undefined;
      res.on('end', () => { record(spec.family, res.statusCode, performance.now() - t, false, defused); result.sent++; done(); });
    });
    req.on('error', () => { record(spec.family, 0, 0, true); result.errors++; result.sent++; done(); });
    if (spec.body !== null && spec.body !== undefined) req.end(spec.body); else req.end();
  }

  function run(opts, finished) {
    let inFlight = 0;
    let started = 0;
    const next = () => {
      if (stop || (opts.requests !== undefined && started >= opts.requests)) {
        if (inFlight === 0) finished();
        return;
      }
      started++;
      inFlight++;
      one(build(opts), () => { inFlight--; next(); });
    };
    for (let i = 0; i < Math.min(opts.concurrency, opts.requests === undefined ? opts.concurrency : opts.requests); i++) next();
  }

  process.on('message', (m) => {
    if (m.cmd === 'run') {
      result.latencies = [];
      result.byFamily = new Map();
      result.sent = 0;
      result.errors = 0;
      // Every run starts fresh: a timed run that has ended must not stop the next one before it begins.
      stop = false;
      if (m.seconds) setTimeout(() => { stop = true; }, m.seconds * 1000);
      run(m, () => {
        process.send({ done: true, sent: result.sent, errors: result.errors, latencies: result.latencies, families: [...result.byFamily.entries()] });
      });
    } else if (m.cmd === 'stop') process.exit(0);
  });
  process.on('disconnect', () => process.exit(0));
  process.send({ ready: true });
  return;
}

// ---------------------------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------------------------
function percentile(sorted, p) {
  if (!sorted || sorted.length === 0) return 0;
  return sorted[Math.max(0, Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1))];
}

/** A latency column: two decimals, right aligned, so the tables line up. */
function ms(value) {
  return (value ? value.toFixed(2) : '-').padStart(9);
}

function spawn(file, argv) {
  return new Promise((resolve) => {
    const child = fork(path.join(__dirname, file), argv, { stdio: ['ignore', 'inherit', 'inherit', 'ipc'] });
    child.once('message', (m) => resolve({ child, port: m.port }));
  });
}

function ask(child, message) {
  return new Promise((resolve) => {
    child.once('message', resolve);
    child.send(message);
  });
}

function runAll(workers, opts) {
  return Promise.all(workers.map((w, i) => new Promise((resolve, reject) => {
    const onExit = (code) => reject(new Error('load process ' + i + ' exited with ' + code));
    w.child.once('exit', onExit);
    w.child.once('message', (m) => {
      w.child.removeListener('exit', onExit);
      if (m && m.fatal) reject(new Error('load process ' + i + ': ' + m.fatal));
      else resolve(m);
    });
    w.child.send(Object.assign({ cmd: 'run', offset: i * 1000 }, opts));
  })));
}

function merge(results) {
  const families = new Map();
  let sent = 0;
  let errors = 0;
  let latencies = [];
  for (const r of results) {
    sent += r.sent;
    errors += r.errors;
    latencies = latencies.concat(r.latencies);
    for (const [name, e] of r.families) {
      const cur = families.get(name) || { sent: 0, refused: 0, allowed: 0, defused: 0, skipped: 0, errors: 0, statuses: {}, lat: [] };
      cur.sent += e.sent; cur.refused += e.refused; cur.allowed += e.allowed; cur.defused += e.defused || 0;
      cur.skipped += e.skipped || 0; cur.errors += e.errors || 0;
      for (const [code, n] of Object.entries(e.statuses)) cur.statuses[code] = (cur.statuses[code] || 0) + n;
      if (e.lat) for (const ms of e.lat) cur.lat.push(ms);
      families.set(name, cur);
    }
  }
  latencies.sort((a, b) => a - b);
  for (const e of families.values()) e.lat.sort((a, b) => a - b);
  return { sent, errors, latencies, families };
}

const ATTACK_FAMILIES = ['sqli', 'sqli-encoded', 'nosql', 'xss', 'traversal', 'cmdi', 'ssti', 'ssrf', 'misc', 'key', 'header', 'csrf'];

(async () => {
  console.log('ironwall under attack - Node ' + process.version + ', ' + require('os').cpus().length + ' cores, seed ' + SEED);

  if (WITH_ENGINE) {
    const ironwall = require('..');
    const wall = ironwall({ log: false, learn: { persist: false } });
    console.log('\nPhase 0: values scored in process, no network');
    console.log('  family             payloads   detected   values/second');
    for (const def of P.VALUE_FAMILIES) {
      const r = P.rng(SEED);
      const values = [];
      for (let i = 0; i < 20000; i++) {
        const v = def.make(r);
        values.push(typeof v === 'object' ? JSON.stringify(v) : v);
      }
      const t = performance.now();
      let hit = 0;
      for (const v of values) { if (wall.check(v, 'body').blocked) hit++; }
      const ms = performance.now() - t;
      console.log('  ' + def.name.padEnd(16) + String(values.length).padStart(9) +
        (def.hostile ? (100 * hit / values.length).toFixed(1) + '%' : hit + ' flagged').padStart(11) +
        Math.round(values.length / (ms / 1000)).toLocaleString('en-GB').padStart(16));
    }
    wall.close();
  }

  const server = await spawn('attack.js', ['--server']);
  const workers = [];
  for (let i = 0; i < WORKERS; i++) workers.push(await spawn('attack.js', ['--worker', String(server.port), String(SEED + i * 7919)]));

  // ---- phase 1: detection, one attack per fresh address ---------------------------------------
  console.log('\nPhase 1: one attack per fresh client address (' + (10000 * WORKERS).toLocaleString('en-GB') + ' requests, ' +
    (32 * WORKERS) + ' connections)');
  console.log('  family           requests   stopped   defused   missed  unsent      p50      p95      p99   answers');
  const detect = merge(await runAll(workers, { families: ATTACK_FAMILIES, requests: 10000, concurrency: 32 }));
  let missed = 0;
  let stopped = 0;
  let skipped = 0;
  let sentTotal = 0;
  for (const name of ATTACK_FAMILIES) {
    const e = detect.families.get(name);
    if (e === undefined) continue;
    missed += e.allowed;
    stopped += e.refused + e.defused;
    skipped += e.skipped;
    sentTotal += e.sent;
    console.log('  ' + name.padEnd(15) + String(e.sent).padStart(9) +
      ((100 * (e.refused + e.defused) / e.sent).toFixed(1) + '%').padStart(10) + String(e.defused).padStart(10) +
      String(e.allowed).padStart(9) + String(e.skipped).padStart(8) +
      ms(percentile(e.lat, 50)) + ms(percentile(e.lat, 95)) + ms(percentile(e.lat, 99)) +
      '   ' + Object.entries(e.statuses).sort((a, b) => b[1] - a[1]).map(([c, n]) => c + ':' + n).join(' ') +
      (e.errors ? ' err:' + e.errors : ''));
  }
  console.log('  ' + 'all attacks'.padEnd(15) + String(sentTotal).padStart(9) +
    ((100 * stopped / sentTotal).toFixed(1) + '%').padStart(10) + ''.padStart(10) +
    String(missed).padStart(9) + String(skipped).padStart(8) +
    ms(percentile(detect.latencies, 50)) + ms(percentile(detect.latencies, 95)) + ms(percentile(detect.latencies, 99)));

  // ---- phase 2: the attacker is banned ---------------------------------------------------------
  // Cross-site forgery is the exception: the address it arrives from is the victim's browser, so
  // no csrf verdict strikes and that row is expected to say no.
  console.log('\nPhase 2: one address keeps attacking, 40 attacks each, then 5 ordinary requests from it');
  console.log('  family           attacks refused   address banned   ordinary requests after the ban');
  for (let i = 0; i < ATTACK_FAMILIES.length; i++) {
    const family = ATTACK_FAMILIES[i];
    await ask(server.child, 'reset');
    const attacker = '203.0.113.' + (10 + i);
    const probe = await runAll([workers[0]], { families: [family], ip: attacker, requests: 40, concurrency: 1 });
    const seq = probe[0].families[0][1];
    const banned = await ask(server.child, { banned: attacker });
    const after = await runAll([workers[0]], { families: ['benign'], ip: attacker, requests: 5, concurrency: 1 });
    console.log('  ' + family.padEnd(15) + String(seq.refused + '/40').padStart(15) +
      (banned.isBanned ? 'yes' : 'no').padStart(17) + '   ' +
      Object.entries(after[0].families[0][1].statuses).map(([c, n]) => c + ':' + n).join(' '));
  }
  await ask(server.child, 'reset');
  const clean = await runAll([workers[0]], { families: ['benign'], requests: 20, concurrency: 1 });
  console.log('  ordinary requests from other addresses: ' + Object.entries(clean[0].families[0][1].statuses).map(([c, n]) => c + ':' + n).join(' '));

  // ---- phase 3: as fast as the machine will go --------------------------------------------------
  console.log('\nPhase 3: mixed attack and ordinary traffic, ' + WORKERS + ' load processes, ' + SECONDS + ' s');
  await ask(server.child, 'reset');
  const t0 = performance.now();
  const load = merge(await runAll(workers, { families: ATTACK_FAMILIES.concat(['benign', 'benign', 'benign']), seconds: SECONDS, concurrency: Math.ceil(RATE / WORKERS / 1000) * 8 }));
  const seconds = (performance.now() - t0) / 1000;
  const stats = await ask(server.child, 'stats');
  console.log('  requests   ' + load.sent.toLocaleString('en-GB') + ' in ' + seconds.toFixed(1) + ' s = ' + Math.round(load.sent / seconds).toLocaleString('en-GB') + ' per second' + (load.errors ? ', ' + load.errors + ' connection errors' : ''));
  console.log('  latency    p50 ' + percentile(load.latencies, 50).toFixed(2) + ' ms   p95 ' + percentile(load.latencies, 95).toFixed(2) +
    ' ms   p99 ' + percentile(load.latencies, 99).toFixed(2) + ' ms   p99.9 ' + percentile(load.latencies, 99.9).toFixed(2) + ' ms');
  console.log('  firewall   blocked ' + stats.stats.blocked.toLocaleString('en-GB') + ', rate-limited ' + stats.stats.rateLimited.toLocaleString('en-GB') +
    ', banned addresses ' + stats.bans.toLocaleString('en-GB'));
  const benignUnderLoad = load.families.get('benign');
  if (benignUnderLoad) {
    console.log('  ordinary traffic during the attack: ' + Object.entries(benignUnderLoad.statuses).sort((a, b) => b[1] - a[1]).map(([c, n]) => c + ':' + n).join(' '));
  }

  // ---- phase 4: a load the machine can carry, for honest percentiles ---------------------------
  console.log('\nPhase 4: the same mixture at ' + (8 * WORKERS) + ' connections, where nothing is queueing');
  await ask(server.child, 'reset');
  const t1 = performance.now();
  const steady = merge(await runAll(workers, { families: ATTACK_FAMILIES.concat(['benign', 'benign', 'benign']), seconds: SECONDS, concurrency: 8 }));
  const steadySeconds = (performance.now() - t1) / 1000;
  console.log('  requests   ' + steady.sent.toLocaleString('en-GB') + ' in ' + steadySeconds.toFixed(1) + ' s = ' +
    Math.round(steady.sent / steadySeconds).toLocaleString('en-GB') + ' per second' + (steady.errors ? ', ' + steady.errors + ' connection errors' : ''));
  console.log('  family           requests      p50      p95      p99     p99.9');
  for (const name of ATTACK_FAMILIES.concat(['benign'])) {
    const f = steady.families.get(name);
    if (f === undefined) continue;
    console.log('  ' + name.padEnd(15) + String(f.sent).padStart(9) +
      ms(percentile(f.lat, 50)) + ms(percentile(f.lat, 95)) + ms(percentile(f.lat, 99)) + ms(percentile(f.lat, 99.9)));
  }
  console.log('  ' + 'everything'.padEnd(15) + String(steady.sent).padStart(9) +
    ms(percentile(steady.latencies, 50)) + ms(percentile(steady.latencies, 95)) +
    ms(percentile(steady.latencies, 99)) + ms(percentile(steady.latencies, 99.9)));

  // ---- phase 5: ordinary traffic only ------------------------------------------------------------
  console.log('\nPhase 5: ordinary traffic from fresh addresses');
  await ask(server.child, 'reset');
  const fp = merge(await runAll(workers, { families: ['benign'], requests: 5000, concurrency: 16 }));
  const e = fp.families.get('benign') || { sent: 0, refused: 0, errors: 0, statuses: {}, lat: [] };
  const answered = e.sent - e.errors;
  console.log('  requests ' + e.sent.toLocaleString('en-GB') + '   refused ' + e.refused +
    (answered > 0 ? ' (' + (100 * e.refused / answered).toFixed(2) + '% of the ' + answered.toLocaleString('en-GB') + ' that were answered)' : '') +
    '   answers ' + Object.entries(e.statuses).sort((a, b) => b[1] - a[1]).map(([c, n]) => c + ':' + n).join(' ') +
    (e.errors ? '   connection errors ' + e.errors : ''));
  const after4 = await ask(server.child, 'stats');
  console.log('  addresses banned by ordinary traffic: ' + after4.bans);

  for (const w of workers) w.child.send({ cmd: 'stop' });
  server.child.kill();
})();
