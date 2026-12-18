'use strict';

const http = require('http');
const net = require('net');

/** Start a server on a free loopback port. @returns {Promise<number>} */
function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => {
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
    server.close(() => resolve());
  });
}

/**
 * One HTTP/1.1 request on its own connection.
 * @returns {Promise<{status: number, headers: object, body: string, json: any}>}
 */
function request(port, opts) {
  opts = opts || {};
  return new Promise((resolve, reject) => {
    const headers = Object.assign({}, opts.headers);
    let payload = opts.body;
    if (payload !== undefined && typeof payload !== 'string' && !Buffer.isBuffer(payload) && !opts.chunks) {
      payload = JSON.stringify(payload);
      if (headers['content-type'] === undefined && headers['Content-Type'] === undefined) headers['content-type'] = 'application/json';
    }
    if (headers['user-agent'] === undefined && headers['User-Agent'] === undefined && opts.noUserAgent !== true) headers['user-agent'] = 'ironwall-test/1.0';
    const req = http.request({ host: '127.0.0.1', port, method: opts.method || (payload !== undefined || opts.chunks ? 'POST' : 'GET'), path: opts.path || '/', headers, agent: false, setHost: opts.setHost !== false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        let json;
        try { json = JSON.parse(body); } catch (_) { json = undefined; }
        resolve({ status: res.statusCode, headers: res.headers, body, json });
      });
      res.on('error', reject);
    });
    req.on('error', reject);
    if (opts.chunks) {
      // chunked transfer encoding, one write per chunk
      let i = 0;
      const next = () => {
        if (i >= opts.chunks.length) { req.end(); return; }
        req.write(opts.chunks[i++]);
        setTimeout(next, opts.chunkDelay || 1);
      };
      next();
    } else if (payload !== undefined) req.end(payload);
    else req.end();
  });
}

/** Send raw bytes and collect whatever comes back until the peer closes or `ms` passes. */
function raw(port, data, ms) {
  return new Promise((resolve) => {
    const sock = net.connect(port, '127.0.0.1');
    const chunks = [];
    let done = false;
    const finish = () => { if (done) return; done = true; sock.destroy(); resolve(Buffer.concat(chunks).toString('latin1')); };
    sock.on('connect', () => sock.write(data));
    sock.on('data', (c) => chunks.push(c));
    sock.on('close', finish);
    sock.on('error', finish);
    setTimeout(finish, ms || 500);
  });
}

/** Build a multipart/form-data body. parts: [{name, value}] or [{name, filename, type, value}] */
function multipart(parts, boundary) {
  const b = boundary || '----ironwallTest7MA4YWxkTrZu0gW';
  const bufs = [];
  for (const p of parts) {
    let head = '--' + b + '\r\nContent-Disposition: form-data; name="' + p.name + '"';
    if (p.filename !== undefined) head += '; filename="' + p.filename + '"';
    head += '\r\n';
    if (p.type) head += 'Content-Type: ' + p.type + '\r\n';
    bufs.push(Buffer.from(head + '\r\n'));
    bufs.push(Buffer.isBuffer(p.value) ? p.value : Buffer.from(String(p.value)));
    bufs.push(Buffer.from('\r\n'));
  }
  bufs.push(Buffer.from('--' + b + '--\r\n'));
  return { body: Buffer.concat(bufs), contentType: 'multipart/form-data; boundary=' + b };
}

/** A request listener that reports what the application received. */
function echo(req, res) {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ method: req.method, url: req.url, length: body.length, body: body.toString('utf8'), headers: req.headers }));
  });
}

module.exports = { listen, close, request, raw, multipart, echo };
