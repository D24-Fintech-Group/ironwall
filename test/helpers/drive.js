'use strict';

const { LOC } = require('../../lib/loc');
const { request, raw, multipart } = require('./http');

const SAFE_HEADER = /^[\t\x20-\x7e\x80-\xff]*$/;

/**
 * Send one corpus value to a server in the given location, the way a client would.
 * @returns {Promise<{status: number, sent: boolean, body: string}>} sent=false when the value cannot be expressed there
 */
async function drive(port, value, loc, opts) {
  opts = opts || {};
  const base = opts.path || '/t';
  if (loc === LOC.QUERY) {
    return wrap(await request(port, { path: base + '?q=' + encodeURIComponent(value) }));
  }
  if (loc === LOC.BODY) {
    if (opts.form) return wrap(await request(port, { path: base, body: 'q=' + encodeURIComponent(value), headers: { 'content-type': 'application/x-www-form-urlencoded' } }));
    return wrap(await request(port, { path: base, body: JSON.stringify({ q: value }), headers: { 'content-type': 'application/json' } }));
  }
  if (loc === LOC.NAME) {
    return wrap(await request(port, { path: base, body: JSON.stringify({ [value]: 'x' }), headers: { 'content-type': 'application/json' } }));
  }
  if (loc === LOC.PATH) {
    if (/[\s\x00-\x1f\x7f-\uffff]/.test(value)) {
      // not a legal request target: send it raw and read the status line
      const res = await raw(port, 'GET ' + value + ' HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: ironwall-test/1.0\r\nConnection: close\r\n\r\n', 400);
      const m = /^HTTP\/1\.1 (\d{3})/.exec(res);
      return { status: m ? Number(m[1]) : 0, sent: true, body: res };
    }
    return wrap(await request(port, { path: value.startsWith('/') ? value : '/' + value }));
  }
  if (loc === LOC.HEADER) {
    if (!SAFE_HEADER.test(value)) {
      const res = await raw(port, 'GET ' + base + ' HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: ironwall-test/1.0\r\nX-Test: ' + value + '\r\nConnection: close\r\n\r\n', 400);
      const m = /^HTTP\/1\.1 (\d{3})/.exec(res);
      return { status: m ? Number(m[1]) : 0, sent: true, body: res };
    }
    return wrap(await request(port, { path: base, headers: { 'x-test': Buffer.from(value, 'utf8').toString('latin1') } }));
  }
  if (loc === LOC.COOKIE) {
    if (!SAFE_HEADER.test(value) || value.indexOf(';') !== -1) return { status: 0, sent: false, body: '' };
    return wrap(await request(port, { path: base, headers: { cookie: 'c=' + Buffer.from(value, 'utf8').toString('latin1') } }));
  }
  if (loc === LOC.FILE) {
    if (/["\r\n]/.test(value)) return { status: 0, sent: false, body: '' };
    const mp = multipart([{ name: 'file', filename: value, type: 'application/octet-stream', value: 'x' }]);
    return wrap(await request(port, { path: base, body: mp.body, headers: { 'content-type': mp.contentType } }));
  }
  return { status: 0, sent: false, body: '' };
}

function wrap(r) { return { status: r.status, sent: true, body: r.body }; }

module.exports = { drive };
