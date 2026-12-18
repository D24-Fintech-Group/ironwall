'use strict';

/**
 * Everything that touches the response: the refusal itself, security headers,
 * cookie hardening, cache-deception and open-redirect checks, and the guard
 * against leaking stack traces or database errors.
 */

const { logSafe } = require('./util');

const STATIC_EXT = /\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|tiff?|woff2?|ttf|otf|eot|mp3|mp4|webm|ogg|wav|flac|avi|mov|pdf|zip|gz|tar|rar|7z|txt|csv|xml|swf|doc|docx|xls|xlsx|ppt|pptx)$/i;
const DYNAMIC_TYPE = /^(?:text\/html|application\/json|application\/xhtml\+xml|application\/[\w.+-]*\+json)/i;
const llm = require('./llm');

// Split in two on purpose: one pattern that matches a cookie name and one that looks for the
// word inside it. The single pattern this replaces had two unbounded [\w.-]* either side of an
// alternation, which a regex engine explores quadratically on a long name.
const COOKIE_NAME = /^(?:__host-|__secure-)?[\w.-]*$/i;
const SESSION_WORD = /sess|sid|token|auth|jwt|login|remember|connect\.sid/i;
const SESSION_COOKIE = { test: (name) => COOKIE_NAME.test(name) && SESSION_WORD.test(name) };
const CSRF_COOKIE = /xsrf|csrf/i;
// Stack frames are indented with a few blanks; the bound keeps the pattern linear on bodies made of white space.
const LEAK_RE = /\n[ \t]{2,16}at[ \t][\w$.<> \[\]]{1,120}\(?(?:\/|[A-Za-z]:\\|node:|file:\/\/)[^\n]{0,300}:\d+:\d+\)?|\bat\s(?:Object|Module|Function|async\s)[\w$.<> ]{0,80}\(\/[^\n]{0,300}:\d+:\d+\)|You have an error in your SQL syntax|SQLSTATE\[|\bORA-\d{5}\b|syntax error at or near|unterminated quoted string|SQLITE_ERROR|SqliteError|ER_PARSE_ERROR|ER_NO_SUCH_TABLE|ER_BAD_FIELD_ERROR|for the right syntax to use near|Unclosed quotation mark after the character string|quoted string not properly terminated|invalid input syntax for (?:type|integer)|Microsoft OLE DB Provider|MongoServerError|MongoError:|SequelizeDatabaseError|PrismaClient\w{0,20}Error|QueryFailedError|node_modules[\/\\][\w@.-]{1,60}[\/\\]/;
const KEEP_ON_BLOCK = /^(?:access-control-|vary$)/;
const MIN_TAINT = 8;
const SCHEME_ONLY = /^(?:https?:?\/{0,2}|\/{1,2}|\\{1,2}|%2f)$/i;
const LINGER_MS = 2000;
// RFC 9113 error code 0x8. Spelled out rather than required from node:http2, which pulls in the
// whole module for one number on a path that most deployments never take.
const NGHTTP2_CANCEL = 8;

function noop() { /* an error on a response that has already been answered needs no handling */ }

function wantsJson(req) {
  const a = req.headers.accept;
  if (typeof a === 'string' && a.indexOf('json') !== -1) return true;
  const ct = req.headers['content-type'];
  if (typeof ct === 'string' && ct.indexOf('json') !== -1) return true;
  if (typeof a === 'string' && a.indexOf('text/html') !== -1) return false;
  return req.headers['x-requested-with'] !== undefined || (req.url || '').startsWith('/api');
}

/**
 * After a refusal was written while the application already holds the response object,
 * anything the application still tries to send is dropped instead of raising errors.
 */
function neutralise(res) {
  res.write = droppedWrite;
  res.end = droppedChain;
  res.writeHead = droppedChain;
  res.setHeader = droppedChain;
  res.removeHeader = dropped;
  res.flushHeaders = dropped;
  if (typeof res.appendHeader === 'function') res.appendHeader = droppedChain;
  if (typeof res.writeContinue === 'function') res.writeContinue = dropped;
  if (typeof res.writeEarlyHints === 'function') res.writeEarlyHints = dropped;
}
function droppedWrite() { return true; }
function droppedChain() { return this; }
function dropped() { /* dropped */ }

/** Write the refusal. Never throws. */
function sendBlock(g, ctx, verdict) {
  const res = ctx.res;
  const req = ctx.req;
  try {
    if (res.headersSent || res.writableEnded || res.destroyed) {
      // Part of a response is already on the wire; the only safe thing left is to cut the connection.
      if (req && typeof req.destroy === 'function' && !req.destroyed) req.destroy();
      return;
    }
    const rcfg = g.cfg.response;
    const status = verdict.status || rcfg.status;
    // Drop what the application may have set before the refusal, except what a browser needs to read the answer.
    if (typeof res.getHeaderNames === 'function') {
      for (const name of res.getHeaderNames()) if (!KEEP_ON_BLOCK.test(name)) res.removeHeader(name);
    }
    res.statusCode = status;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (verdict.retryAfter) res.setHeader('Retry-After', String(Math.max(1, Math.ceil(verdict.retryAfter / 1000))));
    if (status === 405) res.setHeader('Allow', Array.from(g.cfg.methods).join(', '));
    let body;
    let type;
    const info = { id: ctx.incident, status, reason: rcfg.exposeReason ? verdict.id : undefined };
    if (wantsJson(req)) {
      const payload = typeof rcfg.json === 'function' ? rcfg.json(info) : (rcfg.json || { error: status === 429 ? 'too_many_requests' : 'request_blocked', message: rcfg.message, id: ctx.incident, reason: info.reason });
      body = JSON.stringify(payload);
      type = 'application/json; charset=utf-8';
    } else if (rcfg.html) {
      body = typeof rcfg.html === 'function' ? String(rcfg.html(info)) : String(rcfg.html);
      type = 'text/html; charset=utf-8';
    } else {
      body = rcfg.message + ' (ref ' + ctx.incident + ')' + (info.reason ? ' [' + info.reason + ']' : '') + '\n';
      type = 'text/plain; charset=utf-8';
    }
    res.setHeader('Content-Type', type);
    res.setHeader('Content-Length', Buffer.byteLength(body));
    if (typeof res.on === 'function') res.on('error', noop);
    if (req.method === 'HEAD') res.end(); else res.end(body);
    if (ctx.proceeded) neutralise(res);
    // A client that is still sending its body gets a moment to read the answer; after that the
    // connection is closed so that an endless upload cannot keep it busy. On HTTP/2 one stream
    // is cancelled rather than the connection, because the connection carries other requests.
    if (req.complete === false && !ctx.upgrade) {
      if (req.httpVersionMajor === 2) {
        const stream = req.stream;
        if (stream && !stream.destroyed && typeof stream.close === 'function') {
          const timer = setTimeout(() => { if (!req.complete && !stream.destroyed) { try { stream.close(NGHTTP2_CANCEL); } catch (_) { /* already gone */ } } }, LINGER_MS);
          if (typeof timer.unref === 'function') timer.unref();
        }
      } else {
        const socket = req.socket;
        if (socket && !socket.destroyed) {
          const timer = setTimeout(() => { if (!req.complete && !socket.destroyed) socket.destroy(); }, LINGER_MS);
          if (typeof timer.unref === 'function') timer.unref();
        }
      }
    }
  } catch (e) {
    try { if (req && req.socket) req.socket.destroy(); } catch (_) { /* nothing left to do */ }
    g._internalError(e, 'sendBlock');
  }
}

function applyHeaderArg(res, headers) {
  if (Array.isArray(headers)) {
    if (headers.length && Array.isArray(headers[0])) { for (const [k, val] of headers) appendHeader(res, k, val); return; }
    for (let i = 0; i + 1 < headers.length; i += 2) appendHeader(res, headers[i], headers[i + 1]);
    return;
  }
  for (const k of Object.keys(headers)) res.setHeader(k, headers[k]);
}

function appendHeader(res, k, val) {
  const cur = res.getHeader(k);
  if (cur === undefined) res.setHeader(k, val);
  else res.setHeader(k, [].concat(cur, val));
}

function hardenCookie(cookie, cfg, secure) {
  const eq = cookie.indexOf('=');
  if (eq < 1) return cookie;
  const name = cookie.slice(0, eq).trim();
  let out = cookie;
  const lower = cookie.toLowerCase();
  if (cfg.secure && secure && !/;\s*secure\s*(?:;|$)/.test(lower)) out += '; Secure';
  if (cfg.sameSite && !/;\s*samesite\s*=/.test(lower)) out += '; SameSite=' + cfg.sameSite;
  if (cfg.httpOnly && !/;\s*httponly\s*(?:;|$)/.test(lower)) {
    if (cfg.httpOnly === true || (cfg.httpOnly === 'session' && SESSION_COOKIE.test(name) && !CSRF_COOKIE.test(name))) out += '; HttpOnly';
  }
  return out;
}

/**
 * Decide whether a redirect target built from request input is an attempt to leave the site.
 * Only targets that came from the request are judged; redirects the application chose itself are left alone.
 * @returns {string|null} violation id
 */
function redirectIssue(g, ctx, location) {
  const mode = g.cfg.openRedirect;
  if (mode === 'off' || typeof location !== 'string' || location.length === 0) return null;
  const cands = ctx.redirectCandidates;
  if (cands === null) return null;
  let tainted = false;
  for (let i = 0; i < cands.length; i++) {
    const c = cands[i];
    // A candidate has to be long enough, and carry more than scheme punctuation, to say that
    // the target came from the request. "https" or "//" occurs in every absolute Location, so
    // a short fragment anywhere in the query would otherwise mark a redirect the application
    // chose by itself. indexOf covers the whole-value and prefix cases on its own.
    if (c.length >= MIN_TAINT && !SCHEME_ONLY.test(c) && location.indexOf(c) !== -1) { tainted = true; break; }
  }
  // More redirect-shaped values arrived than the request keeps (lib/guard.js). The target cannot be
  // tied to one of them any more, so the target is judged on its own: the forms below are either
  // evasions or schemes no redirect of a web application needs, and an application that chose them
  // itself is in the same trouble as one that took them from the request.
  if (!tainted && ctx.redirectCandidatesTruncated !== true) return null;
  // Evasive forms: browsers treat these as absolute URLs although they look relative.
  if (/^[\s\x00-\x1f]*(?:\/[\/\\]|\\)/.test(location) || /[\x00-\x1f\x7f]/.test(location)) return 'redirect.evasive-target';
  const trimmed = location.trim();
  let target;
  try { target = new URL(trimmed, 'http://' + (ctx.hostHeader || 'localhost')); } catch (_) { return 'redirect.evasive-target'; }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return 'redirect.scheme';
  if (/^https?:(?:[^\/]|\/[^\/])/i.test(trimmed)) return 'redirect.evasive-target';
  if (target.username || target.password) return 'redirect.embedded-credentials';
  const host = target.hostname.toLowerCase();
  if (host === ctx.host) return null;
  if (g.cfg.allowedRedirectHosts !== null && g.cfg.allowedRedirectHosts(host)) return null;
  return mode === 'strict' ? 'redirect.external-target' : null;
}

/** Called once per response, right before the status line and headers are written. */
function onHead(g, ctx, res, status) {
  const cfg = g.cfg;
  g._trackStatus(ctx, status);
  if (cfg.protoCanary) g._checkPrototype(ctx);

  const type = String(res.getHeader('content-type') || '');

  // ---- security headers: only where the application has not set its own ------------------------
  const hd = cfg.headers;
  if (hd !== null) {
    if (hd.contentTypeOptions && res.getHeader('x-content-type-options') === undefined) res.setHeader('X-Content-Type-Options', 'nosniff');
    if (hd.frameOptions && res.getHeader('x-frame-options') === undefined) res.setHeader('X-Frame-Options', hd.frameOptions);
    if (hd.referrerPolicy && res.getHeader('referrer-policy') === undefined) res.setHeader('Referrer-Policy', hd.referrerPolicy);
    if (hd.hsts && ctx.secure && res.getHeader('strict-transport-security') === undefined) res.setHeader('Strict-Transport-Security', hd.hsts);
    if (hd.crossOriginOpenerPolicy && res.getHeader('cross-origin-opener-policy') === undefined) res.setHeader('Cross-Origin-Opener-Policy', hd.crossOriginOpenerPolicy);
    if (hd.crossOriginResourcePolicy && res.getHeader('cross-origin-resource-policy') === undefined) res.setHeader('Cross-Origin-Resource-Policy', hd.crossOriginResourcePolicy);
    if (hd.permittedCrossDomainPolicies && res.getHeader('x-permitted-cross-domain-policies') === undefined) res.setHeader('X-Permitted-Cross-Domain-Policies', hd.permittedCrossDomainPolicies);
    if (hd.originAgentCluster && res.getHeader('origin-agent-cluster') === undefined) res.setHeader('Origin-Agent-Cluster', '?1');
    if (hd.permissionsPolicy && res.getHeader('permissions-policy') === undefined) res.setHeader('Permissions-Policy', hd.permissionsPolicy);
    if (res.getHeader('content-security-policy') === undefined && res.getHeader('content-security-policy-report-only') === undefined) {
      const html = /^(?:text\/html|application\/xhtml\+xml)/i.test(type);
      const policy = html ? hd.csp : hd.cspApi;
      if (policy) res.setHeader('Content-Security-Policy', typeof policy === 'function' ? policy(ctx.req, res) : policy);
    }
    if (hd.removePoweredBy) res.removeHeader('x-powered-by');
    if (hd.corsSanity && res.getHeader('access-control-allow-credentials') !== undefined) {
      const acao = res.getHeader('access-control-allow-origin');
      if (acao === '*' || acao === 'null') {
        res.removeHeader('access-control-allow-credentials');
        g._warnOnce('cors', 'a response combined Access-Control-Allow-Credentials with a wildcard or null origin; the credentials header was removed');
      }
    }
  }

  // ---- cookies ---------------------------------------------------------------------------------------
  if (cfg.cookies !== null) {
    const sc = res.getHeader('set-cookie');
    if (sc !== undefined) {
      if (Array.isArray(sc)) res.setHeader('Set-Cookie', sc.map((c) => hardenCookie(String(c), cfg.cookies, ctx.secure)));
      else res.setHeader('Set-Cookie', hardenCookie(String(sc), cfg.cookies, ctx.secure));
    }
  }

  // ---- web cache deception: a personalised page served under a static-looking URL ----------------------
  if (cfg.cacheDeception && ctx.hasCredentials && status < 400 && DYNAMIC_TYPE.test(type) && STATIC_EXT.test(ctx.pathDecoded)) {
    res.setHeader('Cache-Control', 'no-store, private');
  }

  // ---- modules: the headers are about to leave ------------------------------------------------------------
  if (g.modules.hasResponse && !ctx.skipped && !ctx.allowlisted) g.modules.response(ctx, res, status);
}

/**
 * The guard for what the application sends back on a route that feeds a model.
 * Server-sent events are inspected token by token; an ordinary answer is held (bounded by
 * `output.maxBytes`) and inspected whole, because an exfiltration link is only visible once
 * both halves of it have been written.
 */
function llmOutputState(ctx, res) {
  const cfg = ctx.llmCfg.output;
  const type = String(res.getHeader('content-type') || '');
  if (/^text\/event-stream/i.test(type)) {
    if (!cfg.stream) return { kind: 'pass' };
    return { kind: 'sse', guard: new llm.StreamGuard(streamOptions(cfg)), done: false };
  }
  if (type !== '' && !/^(?:application\/(?:json|x-ndjson|ld\+json|jsonl)|text\/)/i.test(type)) return { kind: 'pass' };
  return { kind: 'buffer', chunks: [], size: 0 };
}

function streamOptions(cfg) {
  return {
    mode: cfg.mode,
    sse: true,
    allowedImageHosts: cfg.allowedImageHosts,
    systemPrompt: cfg.systemPrompt,
    redactSecrets: cfg.redactSecrets,
    minExfilLength: cfg.minExfilLength
  };
}

function asBuffer(chunk, encoding) {
  if (Buffer.isBuffer(chunk)) return chunk;
  if (typeof chunk === 'string') return Buffer.from(chunk, typeof encoding === 'string' ? encoding : 'utf8');
  if (ArrayBuffer.isView(chunk)) return Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  return null;
}

/** Report what the output guard found. @returns {boolean} true when the answer must be replaced */
function reportOutput(g, ctx, findings, secrets) {
  if (findings.length === 0 && secrets === 0) return false;
  const ids = findings.map((f) => f.id);
  if (secrets > 0) ids.push('llm.output-secret');
  const verdict = {
    id: findings.length !== 0 ? findings[0].id : 'llm.output-secret',
    status: 0, strikes: 0,
    detail: ids.join(',') + (secrets > 0 ? ' (' + secrets + ' secrets)' : '')
  };
  g._report(ctx, verdict, false);
  return ctx.llmCfg.output.mode === 'block' && ctx.mode === 'block';
}

/**
 * Wrap the response's writeHead, write and end.
/**
 * Wrap the response's writeHead, write and end.
 *
 * Nothing is sent early or held back. The wrappers look at the response at the last moment
 * before its first byte is committed, which is the only point where the status and headers
 * are final and the body can still be replaced.
 */
function installResponseHooks(g, ctx) {
  const res = ctx.res;
  const origWriteHead = res.writeHead;
  const origEnd = res.end;
  const origWrite = res.write;
  const leakGuard = g.cfg.leakGuard;
  const outCfg = ctx.isLlm && ctx.llmCfg !== null ? ctx.llmCfg.output : null;
  let outState = null;
  let headFired = false;
  let checked = false;
  let endSeen = false;

  /** @returns {object} the output-guard state for this response, created on first body byte */
  const outputState = () => {
    if (outState === null) {
      try { outState = llmOutputState(ctx, res); } catch (e) { g._internalError(e, 'llmOutput'); outState = { kind: 'pass' }; }
    }
    return outState;
  };

  // A runtime guard (or the redirect check below) decided that this request must be refused.
  const blocking = () => ctx.forced !== null && !ctx.refused && ctx.mode === 'block';

  // Modules that learn from what a request turned into hear about it once it is over.
  if (g.modules.hasDone && !ctx.skipped && !ctx.allowlisted) {
    res.once('finish', () => { g.modules.done(ctx, res.statusCode); });
  }

  const preCheck = (status) => {
    if (checked) return;
    checked = true;
    if (status >= 300 && status < 400 && ctx.redirectCandidates !== null && g.cfg.openRedirect !== 'off') {
      const loc = res.getHeader('location');
      if (loc !== undefined) {
        const issue = redirectIssue(g, ctx, String(loc));
        if (issue !== null) {
          // No strike. The verdict is decided by what the application answered, not by anything
          // that identifies the sender: a third party's page can make every visitor's browser
          // send the plain request that provokes it, and striking that would have them all banned
          // from here. The same reasoning is spelled out for the cross-site verdicts in lib/csrf.js.
          const verdict = { id: issue, status: 403, strikes: 0, detail: logSafe(String(loc), 120) };
          if (ctx.mode === 'block') ctx.forced = verdict;
          else g._report(ctx, verdict, true);
        }
      }
    }
  };

  // The three wrappers are bound to names first and assigned afterwards, on purpose. V8 allocates a function
  // literal that is assigned straight to a property in the old generation (it assumes a long-lived method).
  // One such function per request would keep every request's objects alive until the next full collection.
  const writeHead = function ironwallWriteHead(statusCode, reason, obj) {
    if (headFired || ctx.refused) return origWriteHead.apply(this, arguments);
    let headers = obj;
    let message = reason;
    if (typeof reason !== 'string') { headers = reason; message = undefined; }
    try {
      if (headers) applyHeaderArg(res, headers);
      preCheck(statusCode);
    } catch (e) { g._internalError(e, 'writeHead'); }
    if (blocking()) { res.statusCode = statusCode; return res; } // the refusal is written by end() or write()
    headFired = true;
    try { onHead(g, ctx, res, statusCode); } catch (e) { g._internalError(e, 'onHead'); }
    return message !== undefined ? origWriteHead.call(this, statusCode, message) : origWriteHead.call(this, statusCode);
  };

  const write = function ironwallWrite(chunk, encoding, cb) {
    if (!ctx.refused && !res.headersSent) {
      preCheck(res.statusCode);
      if (blocking()) { g._refuse(ctx, ctx.forced); return true; }
    }
    if (outCfg !== null && !ctx.refused && chunk !== undefined && chunk !== null && typeof chunk !== 'function') {
      const state = outputState();
      if (state.kind === 'sse') {
        const buf = asBuffer(chunk, encoding);
        if (buf !== null) {
          try {
            const r = state.guard.push(buf.toString('utf8'));
            if (r.findings.length !== 0) reportOutput(g, ctx, r.findings, 0);
            if (r.blocked) {
              state.done = true;
              const tail = r.out + 'event: error\ndata: {"error":"blocked_by_ironwall"}\n\n';
              origWrite.call(this, tail, 'utf8', typeof encoding === 'function' ? encoding : cb);
              origEnd.call(this);
              return true;
            }
            if (r.out === '') { if (typeof cb === 'function') cb(); else if (typeof encoding === 'function') encoding(); return true; }
            return origWrite.call(this, r.out, 'utf8', typeof encoding === 'function' ? encoding : cb);
          } catch (e) { g._internalError(e, 'llmOutput'); }
        }
      } else if (state.kind === 'buffer') {
        const buf = asBuffer(chunk, encoding);
        if (buf !== null) {
          state.size += buf.length;
          if (state.size <= outCfg.maxBytes) {
            state.chunks.push(buf);
            if (typeof cb === 'function') cb(); else if (typeof encoding === 'function') encoding();
            return true;
          }
          // Too large to hold: send what was held, then let the rest through unscanned.
          g._report(ctx, { id: 'llm.output-too-large', status: 0, strikes: 0, detail: state.size + ' bytes' }, false);
          const held = state.chunks;
          state.kind = 'pass';
          state.chunks = [];
          for (const held1 of held) origWrite.call(this, held1);
          return origWrite.call(this, buf, typeof encoding === 'function' ? encoding : cb);
        }
      }
    }
    return origWrite.apply(this, arguments);
  };

  const end = function ironwallEnd(chunk, encoding, cb) {
    // The headers are already out (a handler that called res.writeHead() itself), so the body
    // cannot be replaced any more. Say so rather than go quiet: the team still learns that a
    // stack trace or a database error left the process. docs/LIMITATIONS.md records this.
    if (!ctx.refused && res.headersSent && !endSeen && leakGuard && res.statusCode >= 500 &&
      chunk && typeof chunk !== 'function' && ctx.req.method !== 'HEAD') {
      endSeen = true;
      try {
        const text = Buffer.isBuffer(chunk) ? (chunk.length <= 65536 ? chunk.toString('utf8') : '') : (typeof chunk === 'string' && chunk.length <= 65536 ? chunk : '');
        if (text.length > 0 && LEAK_RE.test(text)) {
          g.report(ctx, { id: 'leak.error-detail', status: res.statusCode, detail: 'error detail in a ' + res.statusCode + ' response, after the headers were sent' });
        }
      } catch (e) { g._internalError(e, 'leakGuard'); }
    }
    if (!ctx.refused && !res.headersSent) {
      preCheck(res.statusCode);
      if (blocking()) { g._refuse(ctx, ctx.forced); return res; }
      if (!endSeen) {
        endSeen = true;
        try {
          if (leakGuard && res.statusCode >= 500 && chunk && typeof chunk !== 'function' && ctx.req.method !== 'HEAD') {
            const text = Buffer.isBuffer(chunk) ? (chunk.length <= 65536 ? chunk.toString('utf8') : '') : (typeof chunk === 'string' && chunk.length <= 65536 ? chunk : '');
            if (text.length > 0 && LEAK_RE.test(text)) {
              g._report(ctx, { id: 'leak.error-detail', status: res.statusCode, strikes: 0, detail: 'error detail in a ' + res.statusCode + ' response' }, true);
              if (ctx.mode === 'block') {
                const type = String(res.getHeader('content-type') || '');
                const json = /json/i.test(type);
                const body = json ? JSON.stringify({ error: 'internal_error', id: ctx.incident }) : 'Internal Server Error (ref ' + ctx.incident + ')\n';
                if (!json) res.setHeader('Content-Type', 'text/plain; charset=utf-8');
                res.setHeader('Content-Length', Buffer.byteLength(body));
                res.removeHeader('etag');
                return origEnd.call(this, body, typeof encoding === 'function' ? encoding : cb);
              }
            }
          }
        } catch (e) { g._internalError(e, 'leakGuard'); }
      }
    }
    if (outCfg !== null && !ctx.refused && outState !== null && outState.kind !== 'pass') {
      try {
        const finished = finishOutput(g, ctx, res, outState, chunk, encoding);
        if (finished !== null) {
          const done = typeof chunk === 'function' ? chunk : (typeof encoding === 'function' ? encoding : cb);
          return finished.length === 0 ? origEnd.call(this, done) : origEnd.call(this, finished, done);
        }
      } catch (e) { g._internalError(e, 'llmOutput'); }
    } else if (outCfg !== null && !ctx.refused && outState === null && chunk !== undefined && chunk !== null && typeof chunk !== 'function') {
      try {
        const state = outputState();
        if (state.kind !== 'pass') {
          const finished = finishOutput(g, ctx, res, state, chunk, encoding);
          if (finished !== null) {
            const done = typeof encoding === 'function' ? encoding : cb;
            return finished.length === 0 ? origEnd.call(this, done) : origEnd.call(this, finished, done);
          }
        }
      } catch (e) { g._internalError(e, 'llmOutput'); }
    }
    return origEnd.apply(this, arguments);
  };
  res.writeHead = writeHead;
  res.write = write;
  res.end = end;
}

/**
 * Finish the output guard for one response.
 * @returns {Buffer|string|null} the body to send, or null to send what the application wrote
 */
function finishOutput(g, ctx, res, state, chunk, encoding) {
  const cfg = ctx.llmCfg.output;
  if (state.kind === 'sse') {
    if (state.done) return null;
    const last = chunk !== undefined && chunk !== null && typeof chunk !== 'function' ? asBuffer(chunk, encoding) : null;
    let out = '';
    if (last !== null) {
      const r = state.guard.push(last.toString('utf8'));
      if (r.findings.length !== 0) reportOutput(g, ctx, r.findings, 0);
      out += r.out;
    }
    const tail = state.guard.end();
    if (tail.findings.length !== 0) reportOutput(g, ctx, tail.findings, 0);
    out += tail.out;
    return out;
  }
  if (state.kind !== 'buffer') return null;
  const last = chunk !== undefined && chunk !== null && typeof chunk !== 'function' ? asBuffer(chunk, encoding) : null;
  if (last !== null) { state.chunks.push(last); state.size += last.length; }
  if (state.size === 0) return null;
  if (state.size > cfg.maxBytes) {
    g._report(ctx, { id: 'llm.output-too-large', status: 0, strikes: 0, detail: state.size + ' bytes' }, false);
    return Buffer.concat(state.chunks, state.size);
  }
  const text = Buffer.concat(state.chunks, state.size).toString('utf8');
  const opts = { allowedImageHosts: cfg.allowedImageHosts, systemPrompt: cfg.systemPrompt, minExfilLength: cfg.minExfilLength, maxBytes: cfg.maxBytes };
  let body = text;
  let findings;
  let secrets;
  if (cfg.mode === 'redact') {
    const r = llm.sanitizeOutput(text, Object.assign({ redactSecrets: cfg.redactSecrets }, opts));
    body = r.text;
    findings = r.findings;
    secrets = r.secrets;
  } else {
    const r = llm.scanOutput(text, opts);
    findings = r.findings;
    secrets = cfg.redactSecrets ? r.secrets : 0;
  }
  const replace = reportOutput(g, ctx, findings, secrets);
  if (replace) {
    const json = /json/i.test(String(res.getHeader('content-type') || ''));
    body = json ? JSON.stringify({ error: 'response_blocked', id: g._incident(ctx) }) : 'Response blocked (ref ' + g._incident(ctx) + ')\n';
    if (!json) res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  }
  const out = Buffer.from(body, 'utf8');
  if (out.length !== state.size || replace) {
    res.setHeader('Content-Length', String(out.length));
    res.removeHeader('etag');
  }
  return out;
}

module.exports = { sendBlock, installResponseHooks, redirectIssue, hardenCookie, onHead, neutralise, LEAK_RE };
