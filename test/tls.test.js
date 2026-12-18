'use strict';

// TLS settings and post-quantum key exchange, on real loopback TLS connections.
// The certificate is made on the fly with the openssl command; without it these tests are skipped.

const test = require('node:test');
const assert = require('node:assert/strict');
const https = require('node:https');
const tls = require('node:tls');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const ironwall = require('..');

let key = null;
let cert = null;
(function makeCertificate() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iw-tls-'));
  try {
    const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'), '-subj', '/CN=localhost', '-days', '2'], { stdio: 'ignore' });
    if (r.status === 0) { key = fs.readFileSync(path.join(dir, 'k.pem')); cert = fs.readFileSync(path.join(dir, 'c.pem')); }
  } catch (_) { /* no openssl */ } finally { fs.rmSync(dir, { recursive: true, force: true }); }
})();
const needCert = { skip: key === null ? 'the openssl command is not available to create a test certificate' : false };
const status = ironwall.pqStatus();
const needHybrid = { skip: key === null ? needCert.skip : (status.hybridKeyExchange ? false : 'this runtime has no hybrid key exchange') };

function handshake(port, clientOptions) {
  return new Promise((resolve) => {
    const socket = tls.connect(Object.assign({ host: '127.0.0.1', port, rejectUnauthorized: false, servername: 'localhost' }, clientOptions));
    socket.on('secureConnect', () => { const info = { ok: true, protocol: socket.getProtocol(), group: (socket.getEphemeralKeyInfo() || {}).name || null }; socket.end(); resolve(info); });
    socket.on('error', (e) => resolve({ ok: false, error: e.code || e.message }));
  });
}

function startTls(options, handler) {
  return new Promise((resolve) => {
    const server = tls.createServer(options, handler || ((s) => s.end()));
    server.on('tlsClientError', () => {});
    server.listen(0, '127.0.0.1', () => resolve({ port: server.address().port, stop: () => new Promise((r) => server.close(() => r())) }));
  });
}

test('pqStatus() describes the runtime', () => {
  assert.equal(status.node, process.version);
  assert.equal(typeof status.hybridKeyExchange, 'boolean');
  assert.ok(Array.isArray(status.keyExchangeGroups));
  assert.equal(status.keyExchangeGroups.includes('X25519MLKEM768'), status.hybridKeyExchange);
  assert.equal(ironwall.pqStatus(), status, 'cached');
});

test('tls() fills in hardened defaults and keeps what was passed', () => {
  const o = ironwall.tls({ key: 'K', cert: 'C' });
  assert.equal(o.key, 'K');
  assert.equal(o.minVersion, 'TLSv1.2');
  assert.equal(o.honorCipherOrder, true);
  assert.ok(o.ciphers.startsWith('TLS_AES_256_GCM_SHA384'));
  assert.ok(!/CBC|RC4|3DES|MD5|NULL/i.test(o.ciphers));
  assert.equal(o.pq, undefined);
  if (status.hybridKeyExchange) {
    assert.ok(o.ecdhCurve.startsWith('X25519MLKEM768'));
    assert.ok(o.ecdhCurve.endsWith('X25519:P-256:P-384'), 'classical groups remain as fallback');
    assert.equal(ironwall.tls({ pq: 'require' }).minVersion, 'TLSv1.3');
    assert.ok(!ironwall.tls({ pq: 'require' }).ecdhCurve.includes(':X25519:'));
  }
  assert.equal(ironwall.tls({ pq: 'off' }).ecdhCurve, undefined);
  assert.equal(ironwall.tls({ ecdhCurve: 'P-384', minVersion: 'TLSv1.3' }).ecdhCurve, 'P-384', 'explicit settings win');
  assert.throws(() => ironwall.tls({ pq: 'maybe' }), /pq must be/);
});

test('"prefer": hybrid key exchange with modern clients, classical clients still connect', needHybrid, async () => {
  const s = await startTls(ironwall.tls({ key, cert }));
  try {
    const modern = await handshake(s.port, {});
    assert.equal(modern.ok, true);
    assert.equal(modern.protocol, 'TLSv1.3');
    // Node.js reports the negotiated group from version 24 on.
    if (modern.group !== null) assert.match(modern.group, /MLKEM/, 'negotiated ' + modern.group);
    const classical = await handshake(s.port, { ecdhCurve: 'X25519' });
    assert.equal(classical.ok, true, 'a client without post-quantum support is not locked out');
    if (classical.group !== null) assert.equal(classical.group, 'X25519');
    const tls12 = await handshake(s.port, { maxVersion: 'TLSv1.2' });
    assert.equal(tls12.ok, true);
    assert.equal(tls12.protocol, 'TLSv1.2');
  } finally { await s.stop(); }
});

test('"require": only hybrid key exchange is accepted', needHybrid, async () => {
  const s = await startTls(ironwall.tls({ key, cert, pq: 'require' }));
  try {
    assert.equal((await handshake(s.port, {})).ok, true);
    assert.equal((await handshake(s.port, { ecdhCurve: 'X25519' })).ok, false, 'classical-only client refused');
    assert.equal((await handshake(s.port, { ecdhCurve: 'P-256:P-384' })).ok, false);
    assert.equal((await handshake(s.port, { maxVersion: 'TLSv1.2' })).ok, false, 'TLS 1.2 has no hybrid groups');
  } finally { await s.stop(); }
});

test('old protocol versions are refused', needCert, async () => {
  const s = await startTls(ironwall.tls({ key, cert }));
  try {
    const old = await handshake(s.port, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1' }).catch((e) => ({ ok: false, error: e.message }));
    assert.equal(old.ok, false);
  } finally { await s.stop(); }
});

test('an HTTPS server behind ironwall: HSTS, secure cookies, connection details', needCert, async () => {
  const wall = ironwall({ log: false, rateLimit: false });
  let seen = null;
  const server = https.createServer(wall.tls({ key, cert }), (req, res) => { seen = wall.tlsInfo(req); res.setHeader('set-cookie', 'sessionid=abc'); res.end('secure'); });
  wall.attach(server);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const res = await new Promise((resolve, reject) => {
      https.get({ host: '127.0.0.1', port: server.address().port, path: '/', rejectUnauthorized: false, agent: false, headers: { 'user-agent': 't' } }, (r) => { let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ headers: r.headers, body: b })); }).on('error', reject);
    });
    assert.equal(res.body, 'secure');
    assert.match(res.headers['strict-transport-security'], /max-age=15552000/);
    assert.deepEqual(res.headers['set-cookie'], ['sessionid=abc; Secure; SameSite=Lax; HttpOnly']);
    assert.equal(seen.protocol, 'TLSv1.3');
    assert.equal(typeof seen.cipher, 'string');
    if (seen.group !== null) assert.equal(seen.postQuantum, /MLKEM/.test(seen.group));
    else assert.equal(seen.postQuantum, null, 'not reported by this Node.js version');
    assert.equal(wall.tlsInfo({}), null);
  } finally { if (server.closeAllConnections) server.closeAllConnections(); await new Promise((r) => server.close(() => r())); wall.close(); }
});
