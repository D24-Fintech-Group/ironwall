'use strict';

// Framework integrations.
//
// Express, Fastify, Koa and Socket.IO are not installed in this repository's test environment
// (ironwall has no dependencies and its tests add only "ws"). These tests therefore drive the
// adapters through small stand-ins that reproduce the contracts those frameworks define:
// (req, res, next) middleware chains, Fastify's hook and reply objects, Koa's context and
// middleware composition, Socket.IO's server and socket middleware. Underneath, every stand-in
// runs on a real node:http server with real requests.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const ironwall = require('..');
const { listen, close, request, multipart } = require('./helpers/http');

const QUIET = { rateLimit: false, probeLimit: false, authLimit: false };
const JSON_TYPE = { 'content-type': 'application/json' };
const SQLI = "1' UNION SELECT password FROM users--";

/** A (req, res, next) chain with Express-style error handling. */
function chain(...layers) {
  return (req, res) => {
    let i = 0;
    const next = (err) => {
      if (err) { res.statusCode = err.status || 500; res.end('error handler: ' + err.message); return; }
      const layer = layers[i++];
      if (!layer) { res.statusCode = 404; res.end('not found'); return; }
      try { layer(req, res, next); } catch (e) { next(e); }
    };
    next();
  };
}

/** What a JSON body parser does: read the stream, parse, set req.body. */
function jsonParser(req, res, next) {
  if (!/json/.test(req.headers['content-type'] || '')) return next();
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    try { req.body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); req._body = true; next(); } catch (e) { e.status = 400; next(e); }
  });
  req.on('error', next);
  return undefined;
}

async function run(handler, fn, wall) {
  const server = http.createServer(handler);
  const port = await listen(server);
  try { await fn(port); } finally { await close(server); if (wall) wall.close(); }
}

test('Express/Connect style: registered before the body parser', async () => {
  const events = [];
  const wall = ironwall(Object.assign({ log: (e) => events.push(e) }, QUIET));
  let handled = 0;
  const app = chain(wall, jsonParser, (req, res) => { handled++; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ got: req.body || null, url: req.url })); });
  await run(app, async (port) => {
    let r = await request(port, { path: '/api/items?page=2' });
    assert.equal(r.json.url, '/api/items?page=2');
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
    r = await request(port, { path: '/api/items', body: JSON.stringify({ name: 'Widget', qty: 3 }), headers: JSON_TYPE });
    assert.deepEqual(r.json.got, { name: 'Widget', qty: 3 }, 'the parser downstream receives the full body');
    const before = handled;
    r = await request(port, { path: '/api/items', body: JSON.stringify({ name: SQLI }), headers: JSON_TYPE });
    assert.equal(r.status, 403);
    assert.equal(handled, before, 'nothing downstream ran');
    assert.equal((await request(port, { path: '/?q=' + encodeURIComponent(SQLI) })).status, 403);
    assert.equal(wall.info({}), null);
  }, wall);
});

test('Express/Connect style: registered after the body parser, the parsed body is inspected', async () => {
  const wall = ironwall(Object.assign({ log: false }, QUIET));
  const app = chain(jsonParser, wall, (req, res) => res.end('handled'));
  await run(app, async (port) => {
    assert.equal((await request(port, { path: '/a', body: JSON.stringify({ a: 'fine' }), headers: JSON_TYPE })).body, 'handled');
    assert.equal((await request(port, { path: '/a', body: JSON.stringify({ a: { b: [SQLI] } }), headers: JSON_TYPE })).status, 403);
    assert.equal((await request(port, { path: '/a', body: '{"__proto__":{"x":1}}', headers: JSON_TYPE })).status, 403);
  }, wall);
});

test('Express/Connect style: uploads parsed by an upload middleware are checked by file name', async () => {
  const wall = ironwall(Object.assign({ log: false }, QUIET));
  // stands in for multer: consumes the stream, then exposes req.body and req.files
  const upload = (req, res, next) => { req.on('data', () => {}); req.on('end', () => { req.body = { title: 'x' }; req.files = [{ originalname: req.headers['x-test-filename'], size: 3 }]; next(); }); };
  const app = chain(upload, wall, (req, res) => res.end('stored'));
  await run(app, async (port) => {
    const mp = multipart([{ name: 'file', filename: 'a.png', type: 'image/png', value: 'abc' }]);
    const send = (name) => request(port, { path: '/upload', body: mp.body, headers: { 'content-type': mp.contentType, 'x-test-filename': name } });
    assert.equal((await send('photo.png')).body, 'stored');
    assert.equal((await send('shell.php')).status, 400);
    assert.equal((await send('..%2f..%2fx.png')).status === 200, false);
  }, wall);
});

test('the same request is inspected once when middleware and attach() are both used', async () => {
  const events = [];
  const wall = ironwall(Object.assign({ log: (e) => events.push(e) }, QUIET));
  const server = http.createServer(chain(wall, (req, res) => res.end('ok')));
  wall.attach(server);
  const port = await listen(server);
  try {
    await request(port, { path: '/' });
    await request(port, { path: '/?q=' + encodeURIComponent(SQLI) });
    assert.equal(wall.stats().requests, 2);
    assert.equal(events.length, 1);
  } finally { await close(server); wall.close(); }
});

test('a guard error thrown into a route handler becomes the refusal, whatever the error handler writes', async () => {
  const wall = ironwall(Object.assign({ log: false, rules: { disable: ['sqli'] } }, QUIET));
  const db = wall.protectDb({ prepare(text) { return { all: () => [{ text }] }; } }, { dialect: 'sqlite' });
  const app = chain(wall, (req, res) => {
    const name = new URL(req.url, 'http://x').searchParams.get('name');
    const rows = db.prepare("SELECT * FROM users WHERE name = '" + name + "'").all(); // throws IronwallError; the chain's error handler answers
    res.end(JSON.stringify(rows));
  });
  await run(app, async (port) => {
    assert.equal((await request(port, { path: '/?name=alice' })).status, 200);
    const r = await request(port, { path: '/?name=' + encodeURIComponent("x' OR '1'='1") });
    assert.equal(r.status, 403);
    assert.ok(!r.body.includes('error handler'));
  }, wall);
});

// ---- Fastify ---------------------------------------------------------------------------------------------------

function fakeFastify() {
  const hooks = { onRequest: [] };
  let route = null;
  const instance = {
    addHook(name, fn) { (hooks[name] = hooks[name] || []).push(fn); },
    register(plugin, opts) { plugin(instance, opts || {}, () => {}); return instance; },
    all(handler) { route = handler; },
    get server() { return server; }
  };
  const server = http.createServer((raw, rawRes) => {
    const request = { raw, url: raw.url, body: undefined };
    const reply = { raw: rawRes, hijacked: false, hijack() { this.hijacked = true; }, send(payload) { if (this.hijacked) return; rawRes.setHeader('content-type', 'application/json'); rawRes.end(JSON.stringify(payload)); } };
    let i = 0;
    const next = (err) => {
      if (err) { reply.send({ error: err.message }); return; }
      const hook = hooks.onRequest[i++];
      if (hook) { hook(request, reply, next); return; }
      // Fastify parses the body from the raw stream after the onRequest hooks
      const chunks = [];
      raw.on('data', (c) => chunks.push(c));
      raw.on('end', () => { const text = Buffer.concat(chunks).toString('utf8'); request.body = text ? JSON.parse(text) : undefined; route(request, reply); });
    };
    next();
  });
  return instance;
}

test('Fastify plugin: onRequest hook on the raw request, reply hijacked on refusal', async () => {
  const wall = ironwall(Object.assign({ log: false }, QUIET));
  const plugin = wall.fastify;
  assert.equal(plugin[Symbol.for('skip-override')], true, 'the hook must not be encapsulated in the plugin scope');
  assert.equal(wall.fastify, plugin, 'one plugin instance per firewall');
  const fastify = fakeFastify();
  const replies = [];
  fastify.register(plugin);
  fastify.all((request, reply) => { replies.push(reply); reply.send({ body: request.body || null }); });
  const port = await listen(fastify.server);
  try {
    let r = await request(port, { path: '/items', body: JSON.stringify({ a: 1 }), headers: JSON_TYPE });
    assert.deepEqual(r.json, { body: { a: 1 } }, 'the body parser after the hook still gets the body');
    r = await request(port, { path: '/items', body: JSON.stringify({ a: SQLI }), headers: JSON_TYPE });
    assert.equal(r.status, 403);
    assert.equal(replies.length, 1, 'the route did not run for the refused request');
    assert.equal((await request(port, { path: '/items?q=' + encodeURIComponent(SQLI) })).status, 403);
  } finally { await close(fastify.server); wall.close(); }
});

// ---- Koa -------------------------------------------------------------------------------------------------------

function fakeKoa(...middleware) {
  return http.createServer((req, res) => {
    const ctx = { req, res, respond: true, body: undefined, status: 404, url: req.url };
    const dispatch = (i) => (i === middleware.length ? Promise.resolve() : Promise.resolve(middleware[i](ctx, () => dispatch(i + 1))));
    dispatch(0).then(() => {
      if (ctx.respond === false) return;
      res.statusCode = ctx.body === undefined ? ctx.status : 200;
      res.end(ctx.body === undefined ? 'Not Found' : String(ctx.body));
    }, (err) => { res.statusCode = err.status || 500; res.end('koa error: ' + err.message); });
  });
}

test('Koa middleware: downstream runs only for accepted requests, errors propagate', async () => {
  const wall = ironwall(Object.assign({ log: false }, QUIET));
  let downstream = 0;
  const server = fakeKoa(wall.koa(), async (ctx, next) => { downstream++; await next(); }, async (ctx) => {
    if (ctx.url === '/boom') throw Object.assign(new Error('teapot'), { status: 418 });
    const chunks = [];
    for await (const c of ctx.req) chunks.push(c);
    ctx.body = 'koa:' + Buffer.concat(chunks).toString('utf8');
  });
  const port = await listen(server);
  try {
    assert.equal((await request(port, { path: '/a', body: '{"a":1}', headers: JSON_TYPE })).body, 'koa:{"a":1}');
    const before = downstream;
    const r = await request(port, { path: '/a', body: JSON.stringify({ a: SQLI }), headers: JSON_TYPE });
    assert.equal(r.status, 403);
    assert.match(r.body, /request_blocked/);
    assert.equal(downstream, before);
    const boom = await request(port, { path: '/boom' });
    assert.equal(boom.status, 418);
    assert.equal(boom.body, 'koa error: teapot');
  } finally { await close(server); wall.close(); }
});

// ---- Web-standard Request/Response -------------------------------------------------------------------------------

test('fetch-style handler: Request in, Response out', async () => {
  const events = [];
  const wall = ironwall(Object.assign({ log: (e) => events.push(e), limits: { body: '8kb', upload: '64kb' } }, QUIET));
  const app = async (request) => {
    const url = new URL(request.url);
    if (url.pathname === '/echo') return Response.json({ body: await request.text() });
    if (url.pathname === '/boom') return new Response('Error: x\n    at Object.<anonymous> (/srv/app/index.js:10:5)\n', { status: 500 });
    if (url.pathname === '/login') return new Response('ok', { headers: [['set-cookie', 'sessionid=abc; Path=/'], ['set-cookie', 'theme=dark']] });
    if (url.pathname === '/go') return new Response(null, { status: 302, headers: { location: url.searchParams.get('to') } });
    if (url.pathname === '/upload') { const data = await request.arrayBuffer(); return new Response('stored ' + data.byteLength); }
    if (url.pathname === '/empty') return new Response(null, { status: 204 });
    return new Response('<h1>hi</h1>', { headers: { 'content-type': 'text/html' } });
  };
  let n = 0;
  const handler = wall.fetchHandler(app, { clientIp: () => '198.51.100.' + (1 + (n++ % 200)) });
  try {
    let r = await handler(new Request('https://example.com/'));
    assert.equal(r.status, 200);
    assert.equal(await r.text(), '<h1>hi</h1>');
    assert.match(r.headers.get('content-security-policy'), /object-src 'none'/);
    assert.match(r.headers.get('strict-transport-security'), /max-age/);
    r = await handler(new Request("https://example.com/?q=1'%20OR%20'1'='1"));
    assert.equal(r.status, 403);
    r = await handler(new Request('https://example.com/echo', { method: 'POST', body: JSON.stringify({ a: 'hello' }), headers: JSON_TYPE }));
    assert.deepEqual(await r.json(), { body: '{"a":"hello"}' });
    r = await handler(new Request('https://example.com/echo', { method: 'POST', body: JSON.stringify({ a: SQLI }), headers: JSON_TYPE }));
    assert.equal(r.status, 403);
    r = await handler(new Request('https://example.com/echo', { method: 'POST', body: JSON.stringify({ a: 'x'.repeat(10000) }), headers: JSON_TYPE }));
    assert.equal(r.status, 413);
    r = await handler(new Request('https://example.com/boom'));
    assert.equal(r.status, 500);
    assert.ok(!(await r.text()).includes('/srv/app'));
    r = await handler(new Request('https://example.com/login'));
    assert.deepEqual(r.headers.getSetCookie(), ['sessionid=abc; Path=/; Secure; SameSite=Lax; HttpOnly', 'theme=dark; Secure; SameSite=Lax']);
    r = await handler(new Request('https://example.com/go?to=' + encodeURIComponent('//evil.example/')));
    assert.equal(r.status, 403);
    r = await handler(new Request('https://example.com/go?to=' + encodeURIComponent('/next')));
    assert.equal(r.status, 302);
    assert.equal(r.headers.get('location'), '/next');
    r = await handler(new Request('https://example.com/empty'));
    assert.equal(r.status, 204);
    // uploads: small ones are held and checked, large ones are checked while the handler reads them
    const form = new FormData();
    form.append('title', 'holiday');
    form.append('file', new Blob([Buffer.alloc(20000, 0x61)]), 'beach.jpg');
    r = await handler(new Request('https://example.com/upload', { method: 'POST', body: form }));
    assert.match(await r.text(), /^stored \d+$/);
    const evil = new FormData();
    evil.append('file', new Blob([Buffer.alloc(20000, 0x61)]), 'beach.jpg');
    evil.append('note', '<script>alert(1)</script>');
    r = await handler(new Request('https://example.com/upload', { method: 'POST', body: evil }));
    assert.equal(r.status, 403);
    const php = new FormData();
    php.append('file', new Blob(['x']), 'shell.php');
    r = await handler(new Request('https://example.com/upload', { method: 'POST', body: php }));
    assert.equal(r.status, 400);
    assert.equal(wall.stats().faults, 0);
  } finally { wall.close(); }
});

test('fetch-style handler: an unknown client address is not rate-limited as if it were one client', async () => {
  const wall = ironwall({ log: false, rateLimit: { window: '1m', max: 3 } });
  const handler = wall.fetchHandler(async () => new Response('ok'));
  try {
    for (let i = 0; i < 10; i++) assert.equal((await handler(new Request('https://example.com/'))).status, 200);
  } finally { wall.close(); }
});

// ---- Socket.IO ---------------------------------------------------------------------------------------------------

function fakeIo() {
  const io = { middlewares: [], handlers: {}, use(fn) { this.middlewares.push(fn); return this; }, on(ev, fn) { this.handlers[ev] = fn; return this; }, of() { return this; } };
  io.connect = (handshake, address) => new Promise((resolve) => {
    const socket = {
      request: { headers: { host: 'app.example', 'user-agent': 't' }, url: '/socket.io/?EIO=4', method: 'GET', socket: { remoteAddress: address || '198.51.100.77' } },
      handshake: handshake || { auth: {}, query: {} },
      packetMiddleware: [], listeners: {}, disconnected: false, delivered: [],
      use(fn) { this.packetMiddleware.push(fn); },
      on(ev, fn) { this.listeners[ev] = fn; },
      disconnect() { if (!this.disconnected) { this.disconnected = true; if (this.listeners.disconnect) this.listeners.disconnect(); } },
      receive(packet) {
        if (this.disconnected) return;
        let i = 0;
        const next = (err) => { if (err) return; const mw = this.packetMiddleware[i++]; if (mw) mw(packet, next); else this.delivered.push(packet); };
        next();
      }
    };
    let i = 0;
    const next = (err) => { if (err) { resolve({ socket, error: err }); return; } const mw = io.middlewares[i++]; if (mw) mw(socket, next); else resolve({ socket, error: null }); };
    next();
  });
  return io;
}

test('Socket.IO: handshake payload and every event packet are inspected', async () => {
  const events = [];
  const wall = ironwall({ log: (e) => events.push(e), rateLimit: false, websocket: { messages: 5, window: '10s' } });
  const io = fakeIo();
  assert.equal(wall.socketio(io), io);
  try {
    let c = await io.connect({ auth: { token: 'abc' }, query: { room: 'general' } });
    assert.equal(c.error, null);
    c.socket.receive(['chat', { text: 'hello there' }]);
    c.socket.receive(['typing', true]);
    assert.equal(c.socket.delivered.length, 2);
    c.socket.receive(['chat', { text: '<script>alert(1)</script>' }]);
    assert.equal(c.socket.delivered.length, 2, 'the packet was dropped');
    assert.equal(c.socket.disconnected, true, 'and the socket disconnected');
    assert.equal(wall.stats().openSockets, 0);

    c = await io.connect({ auth: { token: "x' OR '1'='1" }, query: {} });
    assert.ok(c.error instanceof Error, 'a hostile handshake payload is refused');

    // the first address is banned by now (two attacks); its next connection is refused outright
    c = await io.connect();
    assert.ok(c.error instanceof Error, 'banned source');

    c = await io.connect(undefined, '198.51.100.78');
    assert.equal(c.error, null);
    for (let i = 0; i < 10; i++) c.socket.receive(['tick', i]);
    assert.equal(c.socket.delivered.length, 4, 'five messages per window, one of them the handshake');
    assert.equal(c.socket.disconnected, true);
    assert.ok(events.some((e) => e.reason === 'ws.rate-limit'));
  } finally { wall.close(); }
});
