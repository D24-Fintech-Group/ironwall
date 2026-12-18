'use strict';

/**
 * Request-body inspection.
 *
 * Text-like bodies (JSON, forms, XML, plain text) are held back until they have
 * been received in full and inspected; only then is the stream released to the
 * application. Nothing downstream runs on a body that is later refused.
 *
 * Multipart uploads are validated as they stream through: each chunk is checked
 * before it is forwarded, so a malformed part header or a hostile field never
 * reaches the application's parser in complete form.
 *
 * To avoid the parsing differences that defeat external firewalls, JSON is read
 * with the same JSON.parse the application will use, every key and value of a
 * form is inspected, and ambiguous encodings are refused instead of guessed.
 */

const zlib = require('zlib');
const { performance } = require('perf_hooks');
const { LOC } = require('./loc');
const { MultipartInspector, parseBoundary, checkFieldName } = require('./multipart');
const { decodeForm, trimEndToAlnum } = require('./util');
const graphql = require('./graphql');

const XML_SKIP = ['xss.html-tag', 'xss.dangerous-tag', 'xss.html-comment'];
const INNER_SCRIPT = /^(?:php\d?|phtml|phar|pht|jspx?|jspf|aspx?|ashx|asmx|cgi|shtml)$/;

function v(id, status, strikes, detail) { return { id, status, strikes, detail: detail || '' }; }

/** @returns {'multipart'|'json'|'form'|'xml'|'html'|'text'|'binary'|'unknown'} */
function classifyContentType(header) {
  if (typeof header !== 'string' || header.length === 0) return 'unknown';
  const semi = header.indexOf(';');
  const t = (semi === -1 ? header : header.slice(0, semi)).trim().toLowerCase();
  if (t === 'multipart/form-data') return 'multipart';
  if (t === 'application/json' || t === 'text/json' || t.endsWith('+json') || t === 'application/csp-report' || t === 'application/x-ndjson') return 'json';
  if (t === 'application/x-www-form-urlencoded') return 'form';
  if (t === 'text/html' || t === 'application/xhtml+xml') return 'html';
  if (t === 'text/xml' || t === 'application/xml' || t.endsWith('+xml')) return 'xml';
  if (t.startsWith('text/') || t === 'application/graphql' || t === 'application/javascript' || t === 'application/x-yaml' || t === 'application/yaml' || t === 'application/sql' || t.startsWith('multipart/')) return 'text';
  return 'binary';
}

/** Guess what an undeclared or binary-typed body really is from its first bytes. */
function sniff(buf) {
  let i = 0;
  const n = Math.min(buf.length, 512);
  if (n >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) i = 3;
  while (i < n && (buf[i] === 32 || buf[i] === 9 || buf[i] === 10 || buf[i] === 13)) i++;
  if (i >= n) return 'text';
  const c = buf[i];
  if (c === 123 || c === 91) return 'json';
  if (c === 60) return 'xml';
  let printable = 0;
  for (let k = 0; k < n; k++) {
    const b = buf[k];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126) || b >= 128) printable++;
  }
  if (printable / n < 0.95) return 'binary';
  // UTF-8 validity of the high bytes decides between text and binary
  const s = buf.toString('utf8', 0, n);
  let bad = 0;
  for (let k = 0; k < s.length; k++) if (s.charCodeAt(k) === 0xfffd) bad++;
  if (bad > 2) return 'binary';
  if (/^[\w%.+\-\[\]]{1,128}=/.test(s)) return 'form';
  return 'text';
}

function looksUtf16(buf) {
  if (buf.length < 2) return false;
  if ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff)) return true;
  if (buf.length >= 4 && ((buf[0] === 0 && buf[1] !== 0 && buf[2] === 0 && buf[3] !== 0) || (buf[0] !== 0 && buf[1] === 0 && buf[2] !== 0 && buf[3] === 0))) return true;
  return false;
}

/** Inflate a compressed body with a hard cap on the output size. Throws on a bomb or on corrupt data. */
function inflate(buf, encoding, max) {
  const opts = { maxOutputLength: max };
  switch (encoding) {
    case 'gzip': case 'x-gzip': return zlib.gunzipSync(buf, opts);
    case 'deflate':
      try { return zlib.inflateSync(buf, opts); } catch (e) { if (e && e.code === 'ERR_BUFFER_TOO_LARGE') throw e; return zlib.inflateRawSync(buf, opts); }
    case 'br': return zlib.brotliDecompressSync(buf, opts);
    case 'zstd':
      if (typeof zlib.zstdDecompressSync !== 'function') { const e = new Error('zstd unsupported'); e.code = 'IRONWALL_UNSUPPORTED'; throw e; }
      return zlib.zstdDecompressSync(buf, opts);
    default: return buf;
  }
}

/**
 * Take the request stream over until its whole body has arrived.
 * `cb(err, buffer, release)` - err is null, 'too-large', 'timeout' or 'aborted'.
 * `release(buffer)` hands the body to the application; without it the stream stays empty.
 *
 * With `soft` set (monitor mode) nothing is ever withheld: when the limit or the timeout is hit,
 * what was gathered is handed back to the stream, the rest flows through untouched, and the
 * callback is told what happened with a null buffer.
 * @returns {boolean} false when the stream is already being consumed and cannot be held
 */
function gather(req, limit, timeoutMs, soft, cb) {
  if (req.readableFlowing === true || req.readableEnded || req.destroyed) return false;
  const chunks = [];
  let size = 0;
  let done = false;
  let timer = null;
  let eofQueued = false;
  const hadOwn = Object.prototype.hasOwnProperty.call(req, 'push');
  const origPush = req.push;
  const restore = () => { if (hadOwn) req.push = origPush; else delete req.push; };
  const cleanup = () => {
    if (timer !== null) { clearTimeout(timer); timer = null; }
    req.removeListener('aborted', onAbort);
    req.removeListener('error', onAbort);
  };
  const release = (buf) => {
    restore();
    if (eofQueued) { if (buf && buf.length) req.unshift(buf); return; }
    if (buf && buf.length) origPush.call(req, buf);
    origPush.call(req, null);
  };
  const giveBack = () => {
    restore();
    for (let i = 0; i < chunks.length; i++) origPush.call(req, chunks[i]);
    chunks.length = 0;
  };
  const finish = (err) => {
    if (done) return;
    done = true;
    cleanup();
    if (err === null) { cb(null, chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, size), release); return; }
    if (soft && err !== 'aborted') { giveBack(); cb(err, null, null); return; }
    chunks.length = 0;
    cb(err, null, restore);
  };
  function onAbort() { finish('aborted'); }
  // Bound to a name first: a function literal assigned straight to a property is allocated in the old
  // generation by V8, and one of those per request keeps the whole request alive until a full collection.
  const push = function ironwallHold(chunk, encoding) {
    if (done) return true; // swallow whatever still arrives after a failure
    if (chunk === null) { finish(null); return false; }
    const b = typeof chunk === 'string' ? Buffer.from(chunk, encoding) : chunk;
    size += b.length;
    if (size > limit) {
      finish('too-large');
      return soft ? origPush.call(req, chunk, encoding) : true;
    }
    chunks.push(b);
    return true;
  };
  req.push = push;
  req.once('aborted', onAbort);
  req.once('error', onAbort);
  // Data that arrived before we were called sits in the stream buffer; reading also starts the flow on HTTP/2.
  const pre = req.read();
  if (pre !== null && pre !== undefined && pre.length) {
    size += pre.length;
    chunks.unshift(pre);
    if (size > limit) { finish('too-large'); return true; }
  }
  const st = req._readableState;
  if (!done && st && st.ended === true) { eofQueued = true; finish(null); return true; }
  if (!done && timeoutMs > 0) {
    timer = setTimeout(() => finish('timeout'), timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
  }
  return true;
}

/**
 * Observe a streaming body: `onChunk(buffer)` and `onEnd()` return a violation or null.
 * A chunk is forwarded to the application only after it passed.
 */
function tap(req, onChunk, onEnd, onViolation) {
  if (req.readableFlowing === true || req.readableEnded || req.destroyed) return false;
  let blocked = false;
  const hadOwn = Object.prototype.hasOwnProperty.call(req, 'push');
  const origPush = req.push;
  const restore = () => { if (hadOwn) req.push = origPush; else delete req.push; };
  const push = function ironwallTap(chunk, encoding) { // bound to a name first, see gather()
    if (blocked) return true;
    if (chunk === null) {
      const viol = onEnd();
      if (viol !== null) { blocked = true; onViolation(viol); return false; }
      restore();
      return origPush.call(req, null);
    }
    const b = typeof chunk === 'string' ? Buffer.from(chunk, encoding) : chunk;
    const viol = onChunk(b);
    if (viol !== null) { blocked = true; onViolation(viol); return true; }
    return origPush.call(req, chunk, encoding);
  };
  req.push = push;
  const pre = req.read();
  if (pre !== null && pre !== undefined && pre.length) {
    const viol = onChunk(pre);
    if (viol !== null) { blocked = true; onViolation(viol); return true; }
    req.unshift(pre);
  }
  const st = req._readableState;
  if (st && st.ended === true) {
    const viol = onEnd();
    restore();
    if (viol !== null) { blocked = true; onViolation(viol); }
  }
  return true;
}

// ---------------------------------------------------------------------------------------------
// Content inspectors. Each returns a verdict (to block) or null.
// `g` is the guard, `ctx` the request context.
// ---------------------------------------------------------------------------------------------

/** Walk a parsed JSON-like value without recursion. */
function inspectValue(g, ctx, root) {
  const L = g.cfg.limits;
  const deny = ctx.route !== null && ctx.route.denyKeys ? ctx.route.denyKeys : null;
  const deadline = ctx.deadline;
  // What a field's name says about its value (lib/real/fields.js): passwords, prose, framework
  // conventions. null when that module is off, and then nothing below differs from a plain walk.
  const fp = g.fields === undefined ? null : g.fields;
  const vals = [root];
  const depths = [0];
  const tags = fp === null ? null : [fp.ROOT];
  const names = fp === null ? null : [''];
  let keys = 0;
  let steps = 0;
  while (vals.length > 0) {
    const val = vals.pop();
    const d = depths.pop();
    const tag = tags === null ? null : tags.pop();
    const name = names === null ? '' : names.pop();
    if (typeof val === 'string') {
      const r = tag === null ? g._scan(ctx, val, LOC.BODY, false, '') : fp.scan(g, ctx, val, LOC.BODY, false, tag, name);
      if (r !== null) return r;
    } else if (val !== null && typeof val === 'object') {
      if (d >= L.jsonDepth) return v('json.too-deep', 400, 3);
      if (Array.isArray(val)) {
        keys += val.length;
        if (keys > L.jsonKeys) return v('json.too-many-keys', 413, 2);
        for (let i = val.length - 1; i >= 0; i--) {
          const el = val[i];
          if (typeof el === 'string' || (el !== null && typeof el === 'object')) {
            vals.push(el); depths.push(d + 1);
            if (tags !== null) { tags.push(tag); names.push(name); }
          }
        }
      } else if (Buffer.isBuffer(val)) {
        continue;
      } else {
        const ks = Object.keys(val);
        keys += ks.length;
        if (keys > L.jsonKeys) return v('json.too-many-keys', 413, 2);
        for (let i = ks.length - 1; i >= 0; i--) {
          const k = ks[i];
          const kt = tag === null ? null : fp.enter(ctx, tag, k, d, LOC.BODY);
          // A documented operator of a framework's filter syntax, inside that framework's filter parameter, is not scanned as a name.
          const r = kt !== null && kt.strapi === true && fp.keyAllowed(kt, k) ? null : g._scan(ctx, k, LOC.NAME, false, k);
          if (r !== null) return r;
          if (deny !== null && deny.has(k.toLowerCase())) return v('body.denied-key', 400, 2, k.slice(0, 60));
          const child = val[k];
          if (k === 'constructor' && child !== null && typeof child === 'object' && Object.prototype.hasOwnProperty.call(child, 'prototype')) return v('proto.constructor-prototype', 400, 5);
          if (kt !== null && kt === fp.PASSWORD) {
            // Any character is valid in a password: type and length only, never the rule engine, never the log.
            const pr = fp.password(ctx, child, false);
            if (pr !== null) return pr;
            continue;
          }
          if (typeof child === 'string' || (child !== null && typeof child === 'object')) {
            vals.push(child); depths.push(d + 1);
            if (tags !== null) { tags.push(kt); names.push(k); }
          }
        }
      }
    }
    if ((++steps & 255) === 0 && performance.now() > deadline) return v('limit.inspection-budget', 413, 5);
  }
  return null;
}

function inspectGraphql(g, ctx, data) {
  const gq = g.cfg.graphql;
  const lim = ctx.route !== null && ctx.route.graphql ? Object.assign({}, gq, ctx.route.graphql) : gq;
  const check = (op) => {
    if (op && typeof op === 'object') {
      const r = graphql.analyzeOperation(op, lim);
      if (!r.ok) return v(r.reason, 400, 3);
    }
    return null;
  };
  if (Array.isArray(data)) {
    if (data.length > lim.maxBatch) return v('graphql.batch-too-large', 400, 3);
    for (const op of data) { const r = check(op); if (r !== null) return r; }
    return null;
  }
  return check(data);
}

function inspectJson(g, ctx, text) {
  let data;
  try { data = JSON.parse(text); } catch (_) {
    // Not valid JSON. A lenient parser downstream might still accept it, so inspect the raw text.
    if (ctx.isLlm) { const r = g._llmValue(ctx, text, 'body'); if (r !== null) return r; }
    return g._scan(ctx, text, LOC.BODY, false, 'body');
  }
  ctx.bodyData = data;
  if (ctx.isAuthRoute) g._noteAccount(ctx, data);
  if (ctx.isGraphql) { const r = inspectGraphql(g, ctx, data); if (r !== null) return r; }
  if (ctx.isLlm) { const r = g._llmInspect(ctx, data); if (r !== null) return r; }
  return inspectValue(g, ctx, data);
}

/** Inspect "a=1&b=2" text: every name and every value, plus the joined form of repeated names. */
function inspectPairs(g, ctx, text, loc, limits) {
  if (text.length === 0) return null;
  let count = 0;
  let start = 0;
  // Only a string with several pairs can contain a repeated name.
  const dup = text.indexOf('&') === -1 ? null : new Map();
  const n = text.length;
  // Per-field treatment (lib/real/fields.js); null when that module is off.
  const fp = g.fields === undefined ? null : g.fields;
  while (start <= n) {
    let end = text.indexOf('&', start);
    if (end === -1) end = n;
    if (end > start) {
      if (++count > limits.params) return v('params.too-many', 413, 2);
      // Bounded by this pair: indexOf from `start` would run to the end of the whole body on
      // a pair with no "=", once per pair, which is quadratic on a body of "a&a&a&...".
      let eq = -1;
      for (let i = start; i < end; i++) { if (text.charCodeAt(i) === 61) { eq = i; break; } }
      const name = eq === -1 ? text.slice(start, end) : text.slice(start, eq);
      const value = eq === -1 ? '' : text.slice(eq + 1, end);
      let tag = null;
      if (name.length > 0) {
        // Structural limits apply to the name as the application's parser will see it.
        let plain = name;
        if (name.indexOf('%') !== -1) { try { plain = decodeURIComponent(name); } catch (_) { plain = name; } }
        const issue = checkFieldName(plain, limits);
        if (issue !== null && issue !== 'field.empty-name') return v(issue, 400, 3);
        if (fp !== null) tag = fp.pair(ctx, plain, loc);
        const r = tag === null ? g._scan(ctx, name, LOC.NAME, true, plain) : fp.scan(g, ctx, name, LOC.NAME, true, tag, plain);
        if (r !== null) return r;
        if (dup !== null && (tag === null || tag !== fp.PASSWORD)) {
          const prev = dup.get(name);
          if (prev === undefined) dup.set(name, value);
          else {
            // Repeated names become arrays; code that stringifies them sees the values joined by commas.
            const joined = prev + ',' + value;
            dup.set(name, joined.length > 8192 ? joined.slice(0, 8192) : joined);
            const rj = tag === null ? g._scan(ctx, joined, loc, true, plain) : fp.scan(g, ctx, joined, loc, true, tag, plain);
            if (rj !== null) return rj;
          }
        }
      }
      if (tag !== null && tag === fp.PASSWORD) {
        // Any character is valid in a password: type and length only, never the rule engine, never the log.
        const r = fp.password(ctx, value, true);
        if (r !== null) return r;
      } else if (value.length > 0) {
        if (ctx.isAuthRoute && loc === LOC.BODY && ctx.account === '') g._noteAccountField(ctx, name, value);
        const r = tag === null ? g._scan(ctx, value, loc, true, name) : fp.scan(g, ctx, value, loc, true, tag, name);
        if (r !== null) return r;
        if (ctx.isLlm && (loc === LOC.BODY || ctx.llmCfg.scanQuery)) {
          const decoded = value.indexOf('%') === -1 && value.indexOf('+') === -1 ? value : decodeForm(value);
          const lv = g._llmValue(ctx, decoded, loc === LOC.BODY ? 'form.' + name : 'query.' + name);
          if (lv !== null) return lv;
        }
      }
    }
    start = end + 1;
  }
  return null;
}

function decodeText(buf, charset) {
  return charset === 'iso-8859-1' || charset === 'latin1' ? buf.toString('latin1') : buf.toString('utf8');
}

/**
 * Inspect a complete body of a known kind.
 * @returns {object|null} verdict
 */
function inspectBuffer(g, ctx, raw, kind, headers) {
  const L = g.cfg.limits;
  let buf = raw;
  const ce = headers['content-encoding'];
  if (ce !== undefined) {
    const enc = String(ce).trim().toLowerCase();
    if (enc !== 'identity') {
      try { buf = inflate(raw, enc, ctx.bodyLimit); } catch (e) {
        if (e && e.code === 'ERR_BUFFER_TOO_LARGE') return v('body.decompression-bomb', 413, 5);
        if (e && e.code === 'IRONWALL_UNSUPPORTED') return v('body.content-encoding', 415, 1);
        return v('body.corrupt-encoding', 400, 2);
      }
    }
  }
  if (buf.length === 0) return null;
  if (looksUtf16(buf)) return v('body.encoding', 415, 3);
  const cs = /;\s*charset\s*=\s*"?([^";\s]{1,40})"?/i.exec(headers['content-type'] || '');
  const text = decodeText(buf, cs ? cs[1].toLowerCase() : 'utf-8');
  ctx.deadline = performance.now() + L.inspectMs;
  g.engine.deadline = ctx.deadline;
  g.engine.timedOut = false;
  let r;
  if (ctx.isLlm) {
    // Every way out of here has to disarm the engine: a deadline left in the past silently
    // cuts short the first window of every later long scan in this process.
    const tl = g._llmTokenLimit(ctx, text);
    if (tl !== null) { g.engine.deadline = 0; return tl; }
  }
  if (kind === 'json') r = inspectJson(g, ctx, text);
  else if (kind === 'form') r = inspectPairs(g, ctx, text, LOC.BODY, L);
  else {
    if (ctx.isLlm) { const lv = g._llmValue(ctx, text, 'body'); if (lv !== null) { g.engine.deadline = 0; return lv; } }
    if (kind === 'xml' || kind === 'html') {
      const merged = new Set(ctx.skipRules || []);
      for (const id of XML_SKIP) merged.add(id);
      const saved = ctx.skipRules;
      ctx.skipRules = merged;
      r = g._scan(ctx, text, LOC.BODY, false, 'body');
      ctx.skipRules = saved;
    } else r = g._scan(ctx, text, LOC.BODY, false, 'body');
  }
  g.engine.deadline = 0;
  if (r === null && g.engine.timedOut) { g.engine.timedOut = false; return v('limit.inspection-budget', 413, 5); }
  if (r === null && g.modules.hasBody) {
    // Modules see the body the way it was parsed: an object for JSON, the pair text for a form.
    // The chain judges each finding where it is raised, so all it reports back is whether the
    // request has already been answered.
    const answered = kind === 'json' && ctx.bodyData !== undefined
      ? g.modules.body(ctx, ctx.bodyData, 'json')
      : g.modules.body(ctx, text, kind === 'form' ? 'form' : 'text');
    if (answered !== null) return answered;
  }
  if (r === null && ctx.risk !== 0) {
    const action = g.policy.riskAction(ctx);
    if (action !== 'allow') {
      const top = ctx.signals.reduce((a, b) => (b.weight > a.weight ? b : a));
      r = v('risk.' + action, action === 'block' ? 0 : 429, action === 'block' ? 2 : 0, 'risk ' + ctx.risk + ', led by ' + top.rule);
      ctx.risk = 0;
    }
  }
  return r;
}

/** Inspect a body the framework has already parsed (the middleware was registered after the body parser). */
function inspectParsed(g, ctx, body, headers) {
  // The same budget as a body this read itself: the engine only watches the clock while a
  // deadline is armed, and it is disarmed again whichever way the walk ends.
  ctx.deadline = performance.now() + g.cfg.limits.inspectMs;
  g.engine.deadline = ctx.deadline;
  g.engine.timedOut = false;
  try {
    const r = inspectParsedValue(g, ctx, body, headers);
    if (r === null && g.engine.timedOut) return v('limit.inspection-budget', 413, 5);
    return r;
  } finally {
    g.engine.timedOut = false;
    g.engine.deadline = 0;
  }
}

function inspectParsedValue(g, ctx, body, headers) {
  if (typeof body === 'string') {
    if (ctx.isLlm) {
      const tl = g._llmTokenLimit(ctx, body);
      if (tl !== null) return tl;
      const lv = g._llmValue(ctx, body, 'body');
      if (lv !== null) return lv;
    }
    return g._scan(ctx, body, LOC.BODY, false, 'body');
  }
  if (Buffer.isBuffer(body)) {
    const kind = classifyContentType(headers['content-type']);
    if (kind === 'binary' || kind === 'unknown' || kind === 'multipart') return null;
    return inspectBuffer(g, ctx, body, kind, Object.assign({}, headers, { 'content-encoding': undefined }));
  }
  if (body !== null && typeof body === 'object') {
    if (ctx.isAuthRoute) g._noteAccount(ctx, body);
    if (ctx.isGraphql) { const r = inspectGraphql(g, ctx, body); if (r !== null) return r; }
    if (ctx.isLlm) { const r = g._llmInspect(ctx, body); if (r !== null) return r; }
    return inspectValue(g, ctx, body);
  }
  return null;
}

/** Checks on an uploaded file's name. @returns {object|null} verdict */
function checkFilename(g, ctx, field, filename) {
  if (filename.length > 255) return v('upload.filename-too-long', 400, 2);
  if (/[\x00-\x1f\x7f]/.test(filename)) return v('upload.filename-control-char', 400, 5);
  const lower = filename.toLowerCase();
  if (lower.indexOf('/') !== -1 || lower.indexOf('\\') !== -1) return v('upload.filename-path', 400, 5);
  const blocked = g.cfg.uploads.blockExtensions;
  if (blocked.size !== 0) {
    const parts = lower.split('.');
    for (let i = 1; i < parts.length; i++) {
      const ext = trimEndToAlnum(parts[i]);
      // The last extension decides what the file is. An inner one matters only for server-side
      // script types, because some web servers execute "shell.php.jpg" as PHP.
      if (blocked.has(ext) && (i === parts.length - 1 || INNER_SCRIPT.test(ext))) return v('upload.blocked-extension', 400, 5, ext);
    }
  }
  return g._scan(ctx, filename, LOC.FILE, false, field);
}

/** Build the multipart validator for a request. @returns {{mp: MultipartInspector}|{error: object}} */
function multipartFor(g, ctx, headers) {
  const pb = parseBoundary(headers['content-type']);
  if (pb.error) return { error: pb.error };
  const hooks = {
    name: (name) => g._scan(ctx, name, LOC.NAME, false, name),
    field: (name, value) => {
      // Per-field treatment (lib/real/fields.js); null when that module is off.
      const fp = g.fields === undefined ? null : g.fields;
      const tag = fp === null ? null : fp.pair(ctx, name, LOC.BODY);
      if (tag !== null && tag === fp.PASSWORD) return fp.password(ctx, value, false);
      if (ctx.isAuthRoute && ctx.account === '') g._noteAccountField(ctx, name, value);
      if (ctx.isLlm) {
        const lv = g._llmValue(ctx, value, 'multipart.' + name);
        if (lv !== null) return lv;
      }
      return tag === null ? g._scan(ctx, value, LOC.BODY, false, name) : fp.scan(g, ctx, value, LOC.BODY, false, tag, name);
    },
    file: (name, filename) => checkFilename(g, ctx, name, filename),
    // A finding on a part is acted on with the state of its rule, so that a rule in `learn`
    // records the part and the parser reads on to the ones after it.
    decide: (viol) => g._streamFinding(ctx, viol).refuse
  };
  return { mp: new MultipartInspector(pb.boundary, g.cfg.limits, hooks, g.cfg.uploads.strictMultipart) };
}

module.exports = {
  classifyContentType, sniff, inflate, gather, tap, inspectBuffer, inspectParsed, inspectPairs, inspectValue, multipartFor, checkFilename, v
};
