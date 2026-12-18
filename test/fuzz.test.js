'use strict';

// Whatever arrives, the firewall must not throw, hang or fault.

const test = require('node:test');
const assert = require('node:assert/strict');
const { Engine } = require('../lib/engine');
const { normalize } = require('../lib/normalize');
const { LOC } = require('../lib/loc');
const { MultipartInspector, parseBoundary } = require('../lib/multipart');
const graphql = require('../lib/graphql');
const sql = require('../lib/rasp/sql');
const { parseIp } = require('../lib/ip');
const { load } = require('./helpers/corpus');
const { start, prng } = require('./helpers/app');
const { request, raw } = require('./helpers/http');

const rnd = prng(20261217);
const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
// encodeURIComponent throws on lone surrogates; a client would send them as replacement characters.
const enc = (s) => encodeURIComponent(s.toWellFormed());
const ALPHABET = ['a', 'Z', '0', ' ', "'", '"', '`', '<', '>', '(', ')', '{', '}', '[', ']', ';', ':', '/', '\\', '.', ',', '-', '_', '=', '+', '*', '&', '|', '%', '$', '#', '@', '!', '?', '~', '^', '\n', '\r', '\t', '\0',
  '%00', '%0a', '%27', '%3c', '%252e', '%c0%af', '%u003c', '&lt;', '&#x27;', '\\u0027', '\\x3c', '\u00e9', '\u200b', '\u202e', '\ud83d\ude00', '\udb40\udc41', '\ud800', 'select', 'union', 'or', 'script', '../', '${', '{{', '--', '/*', '*/'];

function randomString(maxUnits) {
  const n = Math.floor(rnd() * maxUnits);
  let s = '';
  for (let i = 0; i < n; i++) s += pick(ALPHABET);
  return s;
}

function mutate(s) {
  const ops = Math.floor(rnd() * 4) + 1;
  for (let i = 0; i < ops; i++) {
    const pos = Math.floor(rnd() * (s.length + 1));
    const kind = Math.floor(rnd() * 5);
    if (kind === 0) s = s.slice(0, pos) + pick(ALPHABET) + s.slice(pos);
    else if (kind === 1) s = s.slice(0, pos) + s.slice(pos + 1 + Math.floor(rnd() * 3));
    else if (kind === 2) s = s.slice(0, pos) + s.slice(pos).toUpperCase();
    else if (kind === 3) s = s + s.slice(0, pos);
    else s = enc(s.slice(0, pos)) + s.slice(pos);
  }
  return s;
}

test('engine and normaliser accept any string', () => {
  const engine = new Engine({ level: 3 });
  const seeds = load('attacks.txt').concat(load('benign.txt')).map((i) => i.value);
  const locs = [LOC.PATH, LOC.QUERY, LOC.HEADER, LOC.COOKIE, LOC.BODY, LOC.NAME, LOC.FILE];
  for (let i = 0; i < 6000; i++) {
    const value = i % 2 === 0 ? randomString(60) : mutate(pick(seeds));
    const out = [];
    const s = engine.scan(value, pick(locs), rnd() < 0.5, out, null);
    assert.ok(Number.isInteger(s) && s >= 0);
    const n = normalize(value, false);
    assert.equal(typeof n.norm, 'string');
    void n.sql; void n.nows; void n.jn; void n.rawd;
  }
});

test('parsers accept any input', () => {
  for (let i = 0; i < 3000; i++) {
    const s = randomString(40);
    graphql.analyze(s, { maxDepth: 12, maxAliases: 30, maxFields: 2000, maxDirectives: 50, introspection: true });
    parseIp(s);
    parseBoundary('multipart/form-data; boundary=' + s);
    sql.tokenize(s, sql.DIALECTS.standard);
    sql.tokenize(s, sql.DIALECTS.mysql);
    const mp = new MultipartInspector('b', { multipartParts: 10, files: 5, field: 1000, fieldNameLength: 100, fieldNesting: 5, arrayIndex: 100 }, { name: () => null, field: () => null, file: () => null }, true);
    const buf = Buffer.from('--b\r\n' + s + '\r\n--b--\r\n', 'utf8');
    const cut = Math.floor(rnd() * buf.length);
    if (mp.write(buf.subarray(0, cut)) === null && mp.write(buf.subarray(cut)) === null) mp.end();
  }
});

test('a protected server survives malformed and random requests without internal faults', async () => {
  // Malformed requests by the hundred are a campaign; this test asks whether the firewall
  // survives them, so the campaign module is left out of it.
  const app = await start({ rateLimit: false, probeLimit: false, authLimit: false, log: false, agentguard: false });
  try {
    const methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'];
    const types = ['application/json', 'application/x-www-form-urlencoded', 'text/plain', 'application/xml', 'multipart/form-data; boundary=x', 'application/octet-stream', 'text/html; charset=utf-8', 'application/json; charset=utf-16', ''];
    for (let i = 0; i < 300; i++) {
      const method = pick(methods);
      const hasBody = method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS';
      const headers = {};
      const type = pick(types);
      if (type) headers['content-type'] = type;
      const q = enc(randomString(12));
      const res = await request(app.port, { method, path: '/' + q.slice(0, 40) + '?a=' + q + '&' + q.slice(0, 10) + '=1', headers, body: hasBody ? Buffer.from(randomString(50), 'utf8') : undefined });
      assert.ok(res.status >= 200 && res.status < 500, 'status ' + res.status);
    }
    const junk = [
      'GET / HTTP/1.1\r\n\r\n',
      'GET /%zz HTTP/1.1\r\nHost: x\r\n\r\n',
      'GET http://other.example/ HTTP/1.1\r\nHost: x\r\n\r\n',
      'POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nab',
      'POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n',
      'POST / HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: 20\r\n\r\n--b\r\nbroken\r\n--b--\r\n',
      'GET / HTTP/1.1\r\nHost: x\r\nCookie: ' + 'a=b; '.repeat(500) + '\r\n\r\n',
      'GET /' + 'a/'.repeat(300) + ' HTTP/1.1\r\nHost: x\r\n\r\n',
      'OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n',
      '\x00\x01\x02\x03\r\n\r\n'
    ];
    for (const j of junk) await raw(app.port, j, 300);
    const ok = await request(app.port, { path: '/still-alive' });
    assert.equal(ok.status, 200);
    assert.equal(app.wall.stats().faults, 0);
  } finally { await app.stop(); }
});
