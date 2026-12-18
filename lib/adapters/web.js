'use strict';

/**
 * Adapter for handlers written against the web-standard Request/Response
 * interface: `export default { fetch: wall.fetchHandler(app.fetch) }`.
 *
 * Covers frameworks and runtimes whose handler takes a Request and returns a
 * Response. On Node.js such frameworks usually run on a node:http server, where
 * `wall.attach(server)` is the more complete option (it also sees connections
 * and upgrades).
 */

const body = require('../body');
const { onHead, redirectIssue, LEAK_RE } = require('../response');
const { CTX } = require('../guard');
const { ANSWERED } = require('../core/modules');
const { logSafe } = require('../util');

const TOO_LARGE = () => ({ id: 'body.too-large', status: 413, strikes: 1, detail: '' });
const LEAK_LIMIT = 65536;

function collector() {
  const h = new Map();
  return {
    statusCode: 200, headersSent: false, writableEnded: false, destroyed: false, payload: null,
    setHeader(k, v) { h.set(String(k).toLowerCase(), v); return this; },
    getHeader(k) { return h.get(String(k).toLowerCase()); },
    getHeaderNames() { return Array.from(h.keys()); },
    removeHeader(k) { h.delete(String(k).toLowerCase()); },
    writeHead(status) { this.statusCode = status; return this; },
    write() { return true; },
    end(payload) { this.writableEnded = true; this.payload = payload === undefined ? null : payload; return this; },
    toHeaders() {
      const out = new Headers();
      for (const [k, v] of h) {
        if (Array.isArray(v)) { for (const x of v) out.append(k, String(x)); } else out.set(k, String(v));
      }
      return out;
    },
    toResponse() { return new Response(this.payload, { status: this.statusCode, headers: this.toHeaders() }); }
  };
}

function defaultClientIp(request, a) {
  if (a && typeof a === 'object') {
    if (a.remoteAddr && typeof a.remoteAddr.hostname === 'string') return a.remoteAddr.hostname;           // Deno.serve
    if (typeof a.requestIP === 'function') { const r = a.requestIP(request); if (r && r.address) return r.address; } // Bun.serve
    if (a.incoming && a.incoming.socket && a.incoming.socket.remoteAddress) return a.incoming.socket.remoteAddress; // Node adapters
    if (a.socket && a.socket.remoteAddress) return a.socket.remoteAddress;
  }
  return '';
}

async function readBounded(stream, limit) {
  const reader = stream.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      // Not awaited: cancelling one branch of a cloned body only settles once the other branch is finished too.
      reader.cancel().catch(() => { /* already closed */ });
      return null;
    }
    chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
  }
  return chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, size);
}

/** @returns {Promise<{verdict: object|null, request: Request}>} */
async function inspectBody(guard, ctx, request, headers) {
  const kind = body.classifyContentType(headers['content-type']);
  const cl = headers['content-length'];
  const length = cl === undefined ? -1 : Number(cl);
  const upload = kind === 'multipart' || kind === 'binary' || kind === 'unknown';
  if (length > (upload ? ctx.uploadLimit : ctx.bodyLimit)) return { verdict: TOO_LARGE(), request };

  if (upload && (length === -1 || length > ctx.bodyLimit)) {
    // Large or unsized upload: validated while the handler reads it.
    let mp = null;
    if (kind === 'multipart') {
      const m = body.multipartFor(guard, ctx, headers);
      if (m.error) return { verdict: m.error, request };
      mp = m.mp;
    }
    let size = 0;
    let stopped = false;
    // A finding on a body that is already streaming to the handler: the rule's state decides,
    // exactly as it does for a buffered body (guard._streamFinding).
    const fail = (viol, controller) => {
      const act = guard._streamFinding(ctx, viol);
      if (act.stop) stopped = true;
      if (act.refuse === null) return false;
      guard._report(ctx, viol, true);
      if (ctx.forced === null) ctx.forced = viol;
      controller.error(new Error('request body refused'));
      return true;
    };
    const watch = new TransformStream({
      transform(chunk, controller) {
        if (!stopped) {
          size += chunk.byteLength;
          const viol = size > ctx.uploadLimit ? TOO_LARGE() : (mp !== null ? mp.write(Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength)) : null);
          if (viol !== null && fail(viol, controller)) return;
        }
        controller.enqueue(chunk);
      },
      flush(controller) {
        if (stopped || mp === null) return;
        const viol = mp.end();
        if (viol !== null) fail(viol, controller);
      }
    });
    const forwarded = new Request(request.url, { method: request.method, headers: request.headers, body: request.body.pipeThrough(watch), duplex: 'half', signal: request.signal });
    return { verdict: null, request: forwarded };
  }

  const buf = await readBounded(request.clone().body, ctx.bodyLimit);
  if (buf === null) return { verdict: TOO_LARGE(), request };
  let verdict;
  if (kind === 'multipart') {
    const m = body.multipartFor(guard, ctx, headers);
    verdict = m.error ? m.error : (m.mp.write(buf) || m.mp.end());
  } else if (upload) {
    const sniffed = body.sniff(buf);
    verdict = sniffed === 'binary' ? null : body.inspectBuffer(guard, ctx, buf, sniffed, headers);
  } else verdict = body.inspectBuffer(guard, ctx, buf, kind, headers);
  if (verdict === null) verdict = guard._accountLock(ctx);
  return { verdict, request };
}

async function harden(guard, ctx, response) {
  if (typeof Response === 'undefined' || !(response instanceof Response) || response.status < 200) return response;
  const res = collector();
  res.statusCode = response.status;
  const cookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
  for (const [k, v] of response.headers) if (k !== 'set-cookie') res.setHeader(k, v);
  if (cookies.length) res.setHeader('set-cookie', cookies);

  const status = response.status;
  if (status >= 300 && status < 400 && ctx.redirectCandidates !== null && guard.cfg.openRedirect !== 'off') {
    const loc = response.headers.get('location');
    const issue = loc === null ? null : redirectIssue(guard, ctx, loc);
    if (issue !== null) {
      // No strike: see the same verdict in lib/response.js. The response decided this, not the sender.
      const verdict = { id: issue, status: 403, strikes: 0, detail: logSafe(loc, 120) };
      if (guard._decide(ctx, verdict)) return ctx.res.toResponse();
    }
  }
  onHead(guard, ctx, res, status);

  let payload = response.body;
  if (status >= 500 && guard.cfg.leakGuard && payload !== null) {
    const declared = Number(response.headers.get('content-length'));
    if (!(declared > LEAK_LIMIT)) {
      // A streamed body declares no length, so only a bounded prefix is read: .text() would
      // materialise the whole of it (twice, because clone() tees it) before anything could
      // check how big it was, which turns any 500 an attacker can provoke into an out-of-memory.
      // A stack trace or a database error is at the start of such a body, not megabytes into it.
      const prefix = await readBounded(response.clone().body, LEAK_LIMIT).catch(() => null);
      const text = prefix === null ? '' : prefix.toString('utf8');
      if (text.length > 0 && LEAK_RE.test(text)) {
        guard._report(ctx, { id: 'leak.error-detail', status, strikes: 0, detail: 'error detail in a ' + status + ' response' }, true);
        if (ctx.mode === 'block') {
          const json = /json/i.test(String(res.getHeader('content-type') || ''));
          payload = json ? JSON.stringify({ error: 'internal_error', id: ctx.incident }) : 'Internal Server Error (ref ' + ctx.incident + ')\n';
          if (!json) res.setHeader('content-type', 'text/plain; charset=utf-8');
          res.removeHeader('content-length');
          res.removeHeader('etag');
          try { if (response.body) response.body.cancel().catch(() => {}); } catch (_) { /* already used */ }
        }
      }
    }
  }
  return new Response(payload, { status, statusText: response.statusText, headers: res.toHeaders() });
}

/**
 * @param {object} guard
 * @param {Function} handler (request, ...rest) => Response | Promise<Response>
 * @param {object} [opts] { clientIp(request, ...rest): string }
 */
function wrap(guard, handler, opts) {
  if (typeof handler !== 'function') throw new TypeError('ironwall: fetchHandler() needs a handler function');
  const clientIp = opts && typeof opts.clientIp === 'function' ? opts.clientIp : defaultClientIp;
  return async function ironwallFetchHandler(request) {
    const rest = Array.prototype.slice.call(arguments, 1);
    if (guard.cfg.mode === 'off') return handler.apply(this, arguments);
    let url;
    try { url = new URL(request.url); } catch (_) { return handler.apply(this, arguments); }
    const headers = {};
    const rawHeaders = [];
    for (const [k, v] of request.headers) { headers[k] = v; rawHeaders.push(k, v); }
    if (headers.host === undefined) { headers.host = url.host; rawHeaders.push('host', url.host); } // the URL carries what the Host header would say
    let ip = '';
    try { ip = String(clientIp(request, ...rest) || ''); } catch (_) { ip = ''; }
    const req = {
      method: request.method, url: url.pathname + url.search, headers, rawHeaders,
      httpVersionMajor: 1, httpVersionMinor: 1, complete: true,
      socket: { remoteAddress: ip, encrypted: url.protocol === 'https:' }
    };
    const res = collector();
    guard.counters.requests++;
    let ctx;
    let forward = request;
    try {
      ctx = guard._context(req, res);
      req[CTX] = ctx;
      const verdict = guard._inspectHead(ctx);
      // A finding that was already decided where it was raised comes back as the sentinel, not
      // as a verdict: deciding it again here would report the same event twice.
      if (verdict === ANSWERED) return res.toResponse();
      if (verdict !== null && guard._decide(ctx, verdict)) return res.toResponse();
      if (!ctx.skipped && !ctx.allowlisted && request.body !== null && request.body !== undefined) {
        const r = await inspectBody(guard, ctx, request, headers);
        if (r.verdict !== null && guard._decide(ctx, r.verdict)) return res.toResponse();
        forward = r.request;
      }
    } catch (e) {
      guard._internalError(e, 'web');
      if (!guard.cfg.failOpen) return new Response('Internal Server Error\n', { status: 500 });
      return handler.apply(this, arguments);
    }
    ctx.proceeded = true;
    const self = this;
    const call = () => handler.call(self, forward, ...rest);
    let response;
    try {
      response = await (guard.raspActive ? guard.als.run(ctx, call) : call());
    } catch (e) {
      if (ctx.forced !== null && ctx.mode === 'block') { guard._refuse(ctx, ctx.forced); return res.toResponse(); }
      throw e;
    }
    if (ctx.forced !== null && ctx.mode === 'block' && !ctx.refused) { guard._refuse(ctx, ctx.forced); return res.toResponse(); }
    try { return await harden(guard, ctx, response); } catch (e) { guard._internalError(e, 'web'); return response; }
  };
}

module.exports = { wrap };
