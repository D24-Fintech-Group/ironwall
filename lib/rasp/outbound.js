'use strict';

/**
 * Outbound request protection.
 *
 *  - Server-side request forgery: when the destination of an outbound HTTP call
 *    came from the current request, it must resolve to a public address. The check
 *    is made on the address that is actually connected to, so decimal or hex IP
 *    spellings, DNS names that point inwards and redirects do not get around it.
 *  - Egress allowlist (optional): outbound HTTP calls from anywhere in the process,
 *    including dependencies, may only go to listed hosts.
 */

const dns = require('dns');
const { parseIp, classify, CidrSet } = require('../ip');
const { compileHostMatcher } = require('../util');
const { IronwallError, activeContext } = require('../guard');

const REDIRECT = new Set([301, 302, 303, 307, 308]);
const NULL_BODY = new Set([101, 204, 205, 304]);
const URL_IN_TEXT = /[a-z][a-z0-9+.-]{1,15}:\/\/[^\s"'<>\\^`{|}]{1,2048}/gi;
const HAS_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
const HOSTISH = /^(?:\[[0-9a-f:.%]+\]|[\w-]+(?:\.[\w-]+)+\.?|localhost|\d+|0x[0-9a-f]+)(?::\d{1,5})?(?:[\/?#].*)?$/i;
const PATCHED = Symbol.for('ironwall.outbound');

function canonicalHost(h) {
  let s = String(h || '').toLowerCase();
  if (s.charCodeAt(0) === 91 && s.endsWith(']')) s = s.slice(1, -1);
  if (s.endsWith('.')) s = s.slice(0, -1);
  return s;
}

/** Split an allow list into host patterns and address ranges. */
function compileAllow(list) {
  const hosts = [];
  const cidr = new CidrSet();
  for (const item of list || []) {
    const s = String(item).trim();
    if (!s) continue;
    const slash = s.indexOf('/');
    if (parseIp(slash === -1 ? s : s.slice(0, slash)) !== null) cidr.add(s); else hosts.push(s);
  }
  const match = hosts.length ? compileHostMatcher(hosts) : null;
  return {
    empty: hosts.length === 0 && cidr.size === 0,
    host: (h) => (match !== null && match(h)) || (cidr.size !== 0 && cidr.has(h)),
    ip: (p) => cidr.size !== 0 && cidr.hasParsed(p)
  };
}

function isPublic(p) { return p !== null && classify(p) === 'public'; }

/**
 * Judge a URL without resolving it. Useful for validating a webhook or avatar URL when it is saved.
 * A host name still has to be resolved before use; `wall.fetch()` does that.
 * @returns {{ok: boolean, reason?: string, host?: string, url?: URL}}
 */
function checkUrl(input, opts) {
  opts = opts || {};
  let url;
  try { url = input instanceof URL ? input : new URL(String(input)); } catch (_) { return { ok: false, reason: 'ssrf.invalid-url' }; }
  const schemes = opts.schemes || ['http:', 'https:'];
  if (!schemes.includes(url.protocol)) return { ok: false, reason: 'ssrf.scheme', url };
  if (url.username || url.password) return { ok: false, reason: 'ssrf.embedded-credentials', url };
  const host = canonicalHost(url.hostname);
  if (host === '') return { ok: false, reason: 'ssrf.invalid-url', url };
  const allow = opts.allow || compileAllow(opts.allowHosts);
  if (allow.host(host)) return { ok: true, host, url };
  const p = parseIp(host);
  if (p !== null) return isPublic(p) || opts.allowPrivate ? { ok: true, host, url } : { ok: false, reason: 'ssrf.private-address', host, url };
  if (!opts.allowPrivate && (host === 'localhost' || host.endsWith('.localhost'))) return { ok: false, reason: 'ssrf.private-address', host, url };
  return { ok: true, host, url };
}

// ---------------------------------------------------------------------------------------------
// Which hosts did the current request name?
// ---------------------------------------------------------------------------------------------

function tryUrl(set, text) {
  try {
    const u = new URL(text);
    if (u.hostname) set.add(canonicalHost(u.hostname));
  } catch (_) { /* not a URL */ }
}

function addHosts(set, s, depth) {
  if (typeof s !== 'string' || s.length === 0 || s.length > 8192) return;
  const t = s.trim();
  if (HAS_SCHEME.test(t)) tryUrl(set, t);
  else if (t.startsWith('//')) tryUrl(set, 'http:' + t);
  else if (HOSTISH.test(t)) tryUrl(set, 'http://' + t);
  if (t.length > 12 && t.indexOf('://') > 0) {
    URL_IN_TEXT.lastIndex = 0;
    let m;
    let n = 0;
    while ((m = URL_IN_TEXT.exec(t)) !== null && n++ < 20) tryUrl(set, m[0]);
  }
  if (depth === 0 && t.indexOf('%') !== -1) {
    try { const d = decodeURIComponent(t); if (d !== t) addHosts(set, d, 1); } catch (_) { /* not encoded */ }
  }
}

/** Canonical host names that appear in the values of the current request. */
function taintedHosts(ctx) {
  const inputs = ctx.inputs || [];
  let set = ctx.taintedHosts;
  if (set === undefined) {
    set = ctx.taintedHosts = new Set();
    ctx.taintedHostsCount = 0;
    if (typeof ctx.path === 'string') {
      for (const seg of ctx.path.split('/')) {
        if (seg.length < 3) continue;
        let d = seg;
        try { d = decodeURIComponent(seg); } catch (_) { d = seg; }
        addHosts(set, d, 1);
      }
    }
  }
  const self = ctx.selfRefs;
  for (let i = ctx.taintedHostsCount; i < inputs.length; i++) {
    if (self !== null && self !== undefined && self.has(i)) continue;
    addHosts(set, inputs[i], 0);
  }
  ctx.taintedHostsCount = inputs.length;
  return set;
}

// ---------------------------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------------------------

function blockError(reason) {
  return new IronwallError(reason, 'Destination not allowed');
}

/**
 * Every host this process has made an outbound request to since it started. The egress
 * allowlist has to come from the team (only they know which destinations are theirs), so the
 * package learns the list instead of guessing it: it is in the startup report and in
 * wall.rasp.hosts(), ready to be pasted into `rasp: { outbound: { allowHosts: [...] } }`.
 */
const SEEN_HOSTS = new Map(); // host -> first time it was used
const MAX_SEEN = 256;

function recordHost(state, host) {
  if (SEEN_HOSTS.has(host) || SEEN_HOSTS.size >= MAX_SEEN) return;
  SEEN_HOSTS.set(host, Date.now());
  // A named signal without a verdict: a destination nobody has seen before is worth knowing
  // about, but on its own it is no reason to treat the request differently.
  try { state.owner.emit('outbound-host', { host, known: false, at: SEEN_HOSTS.get(host) }); } catch (_) { /* a listener threw */ }
}

/** The outbound hosts this process has used, oldest first. */
function knownHosts() { return [...SEEN_HOSTS.keys()]; }

/** Forget hosts last seen before `cutoff`, so the list stays a picture of what is in use. */
function sweepHosts(cutoff) {
  for (const [host, at] of SEEN_HOSTS) if (at < cutoff) SEEN_HOSTS.delete(host);
}

/**
 * @returns {{action: 'pass'|'block'|'watch', ctx?: object, err?: Error}}
 */
function decide(state, host) {
  const owner = state.owner;
  recordHost(state, host);
  if (state.egress !== null && !state.egress.host(host)) {
    const stop = state.egressMode === 'block' && owner.cfg.mode === 'block';
    owner._processEvent('egress.host-not-allowed', 'outbound request to ' + host, stop);
    if (stop) return { action: 'block', err: blockError('egress.host-not-allowed') };
  }
  const active = activeContext();
  if (active === null) return { action: 'pass' };
  const guard = active.guard;
  const ctx = active.ctx;
  if (state.allow.host(host)) return { action: 'pass' };
  // Once a request has made one call to a destination it named, later calls in the same request
  // are watched too: they may be the redirect hops of that call.
  const tainted = state.mode === 'all' || ctx.ssrfHot === true || taintedHosts(ctx).has(host);
  if (!tainted) return { action: 'pass' };
  ctx.ssrfHot = true;
  const p = parseIp(host);
  if (p !== null) {
    if (isPublic(p)) return { action: 'pass' };
    return guard._sinkViolation('ssrf.private-address', 'outbound request to ' + host, 5, ctx) ? { action: 'block', err: blockError('ssrf.private-address') } : { action: 'pass' };
  }
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return guard._sinkViolation('ssrf.private-address', 'outbound request to ' + host, 5, ctx) ? { action: 'block', err: blockError('ssrf.private-address') } : { action: 'pass' };
  }
  return { action: 'watch', ctx, guard };
}

/** A dns.lookup replacement that refuses results outside the public internet. */
function guardedLookup(guard, state, ctx, orig) {
  return function ironwallLookup(hostname, options, callback) {
    if (typeof options === 'function') { callback = options; options = {}; }
    orig(hostname, options, (err, address, family) => {
      if (err) { callback(err); return; }
      const list = Array.isArray(address) ? address : [{ address, family }];
      for (let i = 0; i < list.length; i++) {
        const p = parseIp(String(list[i].address));
        if (isPublic(p) || (p !== null && state.allow.ip(p))) continue;
        if (guard._sinkViolation('ssrf.private-address', hostname + ' resolves to ' + list[i].address, 5, ctx)) { callback(blockError('ssrf.private-address')); return; }
        break; // monitor mode: reported, not stopped
      }
      callback(null, address, family);
    });
  };
}

async function assertPublic(guard, state, ctx, host) {
  const p = parseIp(host);
  let addresses;
  if (p !== null) addresses = [p];
  else {
    const found = await dns.promises.lookup(host, { all: true });
    addresses = found.map((a) => parseIp(String(a.address)));
  }
  for (const a of addresses) {
    if (isPublic(a) || (a !== null && state.allow.ip(a))) continue;
    if (guard._sinkViolation('ssrf.private-address', host + ' resolves to ' + (a ? a.s : 'an invalid address'), 5, ctx)) throw blockError('ssrf.private-address');
    return;
  }
}

// ---------------------------------------------------------------------------------------------
// Patching http, https and fetch
// ---------------------------------------------------------------------------------------------

function describeRequest(input, options, defaultProtocol) {
  let opts = null;
  let host;
  if (typeof input === 'string' || input instanceof URL) {
    const u = input instanceof URL ? input : new URL(input);
    host = u.hostname;
    if (options !== null && typeof options === 'object') {
      opts = options;
      if (options.hostname || options.host) host = options.hostname || options.host;
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  } else if (input !== null && typeof input === 'object') {
    opts = input;
    host = input.hostname || input.host || 'localhost';
    const proto = input.protocol || defaultProtocol;
    if (proto !== 'http:' && proto !== 'https:') return null;
  } else return null;
  if (opts !== null && (opts.socketPath || typeof opts.createConnection === 'function')) return null;
  return { host: canonicalHost(host), opts };
}

function patchRequest(state, mod, name, defaultProtocol) {
  const orig = mod[name];
  if (typeof orig !== 'function') return;
  mod[name] = function ironwallRequest(input, options, cb) {
    let info = null;
    try { info = describeRequest(input, options, defaultProtocol); } catch (_) { info = null; }
    if (info === null) return orig.apply(this, arguments);
    const d = decide(state, info.host);
    if (d.action === 'pass') return orig.apply(this, arguments);
    if (d.action === 'block') throw d.err;
    // The destination is a host name taken from the request: resolve it under watch, on a fresh connection.
    const base = info.opts || {};
    const extra = { lookup: guardedLookup(d.guard, state, d.ctx, typeof base.lookup === 'function' ? base.lookup : dns.lookup) };
    const agent = base.agent;
    if (agent === undefined || agent === null || agent === mod.globalAgent || (agent && agent.constructor === mod.Agent)) {
      extra.agent = new mod.Agent(Object.assign({}, agent && agent.options, { keepAlive: false }));
    }
    const merged = Object.assign({}, base, extra);
    if (typeof input === 'string' || input instanceof URL) return orig.call(this, input, merged, typeof options === 'function' ? options : cb);
    return orig.call(this, merged, typeof options === 'function' ? options : cb);
  };
}

function isReplayable(body) {
  return body === undefined || body === null || typeof body === 'string' || body instanceof URLSearchParams || body instanceof ArrayBuffer || ArrayBuffer.isView(body) ||
    (typeof Blob !== 'undefined' && body instanceof Blob) || (typeof FormData !== 'undefined' && body instanceof FormData);
}

async function watchedFetch(guard, state, ctx, origFetch, input, init, url) {
  const isRequest = typeof Request !== 'undefined' && input instanceof Request;
  const mode = (init && init.redirect) || (isRequest ? input.redirect : 'follow');
  let method = String((init && init.method) || (isRequest ? input.method : 'GET')).toUpperCase();
  let body = init ? init.body : undefined;
  const headers = new Headers((init && init.headers) || (isRequest ? input.headers : undefined));
  let current = url;
  for (let hop = 0; hop <= 20; hop++) {
    await assertPublic(guard, state, ctx, canonicalHost(current.hostname));
    let res;
    if (hop === 0) res = await origFetch(input, Object.assign({}, init, { redirect: 'manual' }));
    else {
      const next = Object.assign({}, init, { method, headers, body, redirect: 'manual' });
      if (init === undefined && isRequest) { next.signal = input.signal; }
      res = await origFetch(current.href, next);
    }
    if (!REDIRECT.has(res.status) || mode === 'manual') return res;
    const location = res.headers.get('location');
    if (location === null) return res;
    if (mode === 'error') { if (res.body) res.body.cancel().catch(() => {}); throw new TypeError('fetch failed: unexpected redirect'); }
    let nextUrl;
    try { nextUrl = new URL(location, current); } catch (_) { return res; }
    if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') return res;
    if (res.body) res.body.cancel().catch(() => {});
    if ((res.status === 303 && method !== 'HEAD') || ((res.status === 301 || res.status === 302) && method === 'POST')) {
      method = 'GET'; body = undefined;
      for (const h of ['content-type', 'content-length', 'content-encoding', 'content-language', 'content-location']) headers.delete(h);
    } else if (hop === 0 && isRequest && init === undefined && input.body !== null) {
      throw new TypeError('fetch failed: cannot follow a redirect with a streamed request body');
    } else if (!isReplayable(body)) {
      throw new TypeError('fetch failed: cannot follow a redirect with a streamed request body');
    }
    if (nextUrl.origin !== current.origin) { headers.delete('authorization'); headers.delete('cookie'); headers.delete('proxy-authorization'); }
    const host = canonicalHost(nextUrl.hostname);
    const p = parseIp(host);
    if (p !== null && !isPublic(p) && !state.allow.host(host)) {
      if (guard._sinkViolation('ssrf.private-address', 'redirect to ' + host, 5, ctx)) throw blockError('ssrf.private-address');
    }
    current = nextUrl;
  }
  throw new TypeError('fetch failed: redirect count exceeded');
}

/**
 * Guard outbound HTTP made with http, https and fetch.
 * @param {object} guard
 * @param {object} [opts]
 * @param {'tainted'|'all'} [opts.mode] 'tainted' (default) checks destinations named by the current request; 'all' checks every outbound call made while handling a request
 * @param {string[]} [opts.allowHosts] hosts, "*.example.com" patterns, addresses or CIDR ranges that may be reached even though they are not public
 * @param {{allow: string[], mode?: 'block'|'monitor'}} [opts.egress] process-wide allowlist of outbound hosts
 */
function protectOutbound(guard, opts) {
  opts = opts || {};
  guard._enableRasp();
  if (opts.mode !== undefined && opts.mode !== 'tainted' && opts.mode !== 'all') throw new TypeError('ironwall: protectOutbound mode must be "tainted" or "all"');
  let egress = null;
  if (opts.egress) {
    if (!Array.isArray(opts.egress.allow)) throw new TypeError('ironwall: egress.allow must be a list of hosts');
    egress = compileAllow(opts.egress.allow);
  }
  const state = { owner: guard, mode: opts.mode || 'tainted', allow: compileAllow(opts.allowHosts), egress, egressMode: opts.egress && opts.egress.mode === 'monitor' ? 'monitor' : 'block' };
  const http = require('http');
  const https = require('https');
  if (http[PATCHED]) { http[PATCHED].state = state; return state; }
  const holder = { state };
  Object.defineProperty(http, PATCHED, { value: holder, enumerable: false, configurable: true });
  // The wrappers read the state through the holder so that a later call can replace the settings.
  const live = new Proxy({}, { get: (_, key) => holder.state[key] });
  patchRequest(live, http, 'request', 'http:');
  patchRequest(live, http, 'get', 'http:');
  patchRequest(live, https, 'request', 'https:');
  patchRequest(live, https, 'get', 'https:');
  if (typeof globalThis.fetch === 'function') {
    const origFetch = globalThis.fetch;
    globalThis.fetch = function ironwallFetch(input, init) {
      let url;
      try {
        url = new URL(typeof input === 'string' ? input : (input instanceof URL ? input.href : input.url));
      } catch (_) { return origFetch.call(this, input, init); }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') return origFetch.call(this, input, init);
      let d;
      try { d = decide(live, canonicalHost(url.hostname)); } catch (e) { guard._internalError(e, 'outbound'); return origFetch.call(this, input, init); }
      if (d.action === 'pass') return origFetch.call(this, input, init);
      if (d.action === 'block') return Promise.reject(d.err);
      return watchedFetch(d.guard, live, d.ctx, origFetch, input, init, url);
    };
  }
  try { require('module').syncBuiltinESMExports(); } catch (_) { /* older runtime */ }
  return state;
}

// ---------------------------------------------------------------------------------------------
// An HTTP client for URLs that come from users
// ---------------------------------------------------------------------------------------------

function requestOnce(url, address, family, method, headers, body, timeoutMs, signal) {
  return new Promise((resolve, reject) => {
    const mod = url.protocol === 'https:' ? require('https') : require('http');
    const req = mod.request(url, {
      method, headers, agent: false,
      // Connect to the address that was validated, whatever the name resolves to by now.
      lookup: (hostname, options, cb) => (options && options.all ? cb(null, [{ address, family }]) : cb(null, address, family))
    }, resolve);
    req.on('error', reject);
    req.setTimeout(timeoutMs, () => req.destroy(Object.assign(new Error('request timed out'), { code: 'ETIMEDOUT' })));
    if (signal) {
      if (signal.aborted) { req.destroy(signal.reason instanceof Error ? signal.reason : new Error('aborted')); return; }
      signal.addEventListener('abort', () => req.destroy(signal.reason instanceof Error ? signal.reason : new Error('aborted')), { once: true });
    }
    if (body !== undefined && body !== null) req.end(body); else req.end();
  });
}

/**
 * Fetch a URL that came from a user. Only http and https, no credentials in the URL, every hop
 * (including redirects) must resolve to public addresses, and the connection goes to exactly the
 * address that was checked.
 * @param {object} guard
 * @param {string|URL} input
 * @param {object} [init] { method, headers, body (string | Buffer | Uint8Array), signal }
 * @param {object} [opts] { allowHosts, allowPrivate, maxRedirects = 5, timeout = 10000, maxBytes = 10 MiB }
 * @returns {Promise<Response>}
 */
async function safeFetch(guard, input, init, opts) {
  init = init || {};
  opts = opts || {};
  const { Readable, Transform } = require('stream');
  const allow = compileAllow(opts.allowHosts);
  const maxRedirects = opts.maxRedirects === undefined ? 5 : opts.maxRedirects;
  const timeoutMs = opts.timeout === undefined ? 10000 : opts.timeout;
  const maxBytes = opts.maxBytes === undefined ? 10 * 1048576 : opts.maxBytes;
  const deadline = Date.now() + timeoutMs;
  const refuse = (reason, detail) => {
    if (guard) guard._sinkViolation(reason, detail, 5);
    return blockError(reason);
  };
  let method = String(init.method || 'GET').toUpperCase();
  let body = init.body;
  if (body !== undefined && body !== null && typeof body !== 'string' && !Buffer.isBuffer(body) && !(body instanceof Uint8Array)) throw new TypeError('ironwall: fetch() body must be a string, Buffer or Uint8Array');
  const headers = {};
  if (init.headers) {
    const src = typeof init.headers.entries === 'function' ? Array.from(init.headers.entries()) : Object.entries(init.headers);
    for (const [k, v] of src) headers[String(k).toLowerCase()] = String(v);
  }
  if (headers['accept-encoding'] === undefined) headers['accept-encoding'] = 'identity';
  let current = String(input instanceof URL ? input.href : input);
  for (let hop = 0; ; hop++) {
    const verdict = checkUrl(current, { allow, allowPrivate: opts.allowPrivate, schemes: opts.schemes });
    if (!verdict.ok) throw refuse(verdict.reason, 'outbound request to ' + String(current).slice(0, 120));
    const url = verdict.url;
    const host = verdict.host;
    let address;
    let family;
    const literal = parseIp(host);
    if (literal !== null) { address = literal.s; family = literal.v; } else {
      const found = await dns.promises.lookup(host, { all: true });
      if (found.length === 0) throw Object.assign(new Error('no address for ' + host), { code: 'ENOTFOUND' });
      if (!opts.allowPrivate && !allow.host(host)) {
        for (const a of found) {
          const p = parseIp(String(a.address));
          if (!isPublic(p) && !(p !== null && allow.ip(p))) throw refuse('ssrf.private-address', host + ' resolves to ' + a.address);
        }
      }
      address = found[0].address; family = found[0].family;
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw Object.assign(new Error('request timed out'), { code: 'ETIMEDOUT' });
    const res = await requestOnce(url, address, family, method, headers, body, remaining, init.signal);
    const location = res.headers.location;
    if (REDIRECT.has(res.statusCode) && location !== undefined && init.redirect !== 'manual') {
      res.resume();
      if (init.redirect === 'error' || hop >= maxRedirects) throw refuse('ssrf.too-many-redirects', 'redirect chain from ' + String(input).slice(0, 120));
      let next;
      try { next = new URL(location, url); } catch (_) { throw refuse('ssrf.invalid-url', 'redirect to an invalid URL'); }
      if ((res.statusCode === 303 && method !== 'HEAD') || ((res.statusCode === 301 || res.statusCode === 302) && method === 'POST')) {
        method = 'GET'; body = undefined;
        delete headers['content-type']; delete headers['content-length'];
      }
      if (next.origin !== url.origin) { delete headers.authorization; delete headers.cookie; delete headers['proxy-authorization']; }
      current = next.href;
      continue;
    }
    const outHeaders = new Headers();
    for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) {
      try { outHeaders.append(res.rawHeaders[i], res.rawHeaders[i + 1]); } catch (_) { /* a header name fetch does not accept */ }
    }
    let stream = null;
    if (!NULL_BODY.has(res.statusCode) && method !== 'HEAD') {
      let seen = 0;
      const cap = new Transform({
        transform(chunk, enc, cb) {
          seen += chunk.length;
          if (seen > maxBytes) { cb(Object.assign(new Error('response larger than ' + maxBytes + ' bytes'), { code: 'IRONWALL_RESPONSE_TOO_LARGE' })); res.destroy(); return; }
          cb(null, chunk);
        }
      });
      res.on('error', (e) => cap.destroy(e));
      res.pipe(cap);
      stream = Readable.toWeb(cap);
    } else res.resume();
    const response = new Response(stream, { status: res.statusCode, statusText: res.statusMessage || '', headers: outHeaders });
    Object.defineProperty(response, 'url', { value: url.href });
    return response;
  }
}

module.exports = { protectOutbound, safeFetch, checkUrl, taintedHosts, canonicalHost, compileAllow, knownHosts, sweepHosts, _watchedFetch: watchedFetch };
