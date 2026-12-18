'use strict';

/**
 * The guard: one instance holds the configuration, the rule engine and the
 * per-source state, and decides for every request whether it may proceed.
 *
 * Order of work for a request, cheapest first:
 *   1. who is asking (client address, allow/block lists, bans, origin lock)
 *   2. is the request well-formed (protocol checks)
 *   3. is the source within its rate limits
 *   4. is it a known scanner
 *   5. do the URL, headers and cookies contain an attack
 *   6. is it a cross-site forgery
 *   7. does the body contain an attack
 * The response is then hardened on its way out.
 */

const { EventEmitter } = require('events');
const crypto = require('crypto');
const { AsyncLocalStorage } = require('async_hooks');
const { performance } = require('perf_hooks');
const { resolveConfig } = require('./config');
const { Engine } = require('./engine');
const { LOC, LOC_NAMES } = require('./loc');
const { rateKey, classify, parseIp } = require('./ip');
const { WindowCounter, Gauge } = require('./ratelimit');
const { Reputation } = require('./reputation');
const protocol = require('./protocol');
const scanner = require('./scanner');
const body = require('./body');
const graphql = require('./graphql');
const { checkCsrf, originAllowed } = require('./csrf');
const { sendBlock, installResponseHooks } = require('./response');
const llm = require('./llm');
const { logSafe, parseDuration, decodeForm } = require('./util');

const files = require('./privacy/files');
const RASP_RULES = require('./rasp/rules');
const { Policy } = require('./core/policy');
const { Modules, ANSWERED } = require('./core/modules');
const { Challenge } = require('./core/challenge');
const { Report } = require('./core/report');

const SEEN = Symbol.for('ironwall.seen');
const CTX = Symbol.for('ironwall.context');
const PROBE = Object.freeze({});
// Carrier-grade NAT (100.64.0.0/10) is deliberately absent: it carries real clients through
// NAT64/464XLAT and some load-balancer topologies, so it must still be limited and banned.
const PRIVATE_CLASSES = new Set(['private', 'loopback', 'linklocal', 'unspecified', 'invalid']);
const NO_BODY_METHODS = protocol.BODYLESS;
const NAME_PLAIN = /^[\w.\-\[\]]*$/;
// Headers whose value names this server rather than a destination the request chose.
const SELF_HEADERS = new Set(['host', ':authority', 'origin', 'referer', 'x-forwarded-host']);
// The ones a host allowlist actually validates. Origin and Referer are checked against nothing,
// so a stranger can name any address in them and they stay evidence.
const HOST_SELF_HEADERS = new Set(['host', ':authority', 'x-forwarded-host']);
const LOCATIONS = { path: LOC.PATH, query: LOC.QUERY, header: LOC.HEADER, cookie: LOC.COOKIE, body: LOC.BODY, name: LOC.NAME, filename: LOC.FILE, websocket: LOC.WS };

/**
 * Remembers short values that the rule engine found clean.
 *
 * Header values and field names repeat from request to request (the same browsers, the same
 * forms and JSON shapes), so most of them need to be inspected only once. The result of an
 * inspection depends on nothing but the value, so a remembered verdict is always the verdict
 * a fresh inspection would give. Two generations keep the memory bounded.
 */
class CleanCache {
  constructor(max) { this.max = max; this.cur = new Set(); this.prev = new Set(); }
  has(value) {
    if (this.cur.has(value)) return true;
    if (this.prev.has(value)) { this.add(value); return true; }
    return false;
  }
  add(value) {
    if (this.cur.size >= this.max) { this.prev = this.cur; this.cur = new Set(); }
    this.cur.add(value);
  }
}

// An Accept header made of plain media ranges ("text/html, application/json;q=0.9, */*") cannot carry a
// payload, but "*/*" at its end reads like a comment marker to the SQL rules. Such values are not scanned.
const MEDIA_RANGE = '(?:\\*\\/\\*|[a-z0-9][a-z0-9.+_-]{0,40}\\/(?:\\*|[a-z0-9][a-z0-9.+_-]{0,60}))(?: ?; ?[a-z0-9_-]{1,20}=[a-z0-9.+_-]{1,40}){0,4}';
const PLAIN_ACCEPT = new RegExp('^' + MEDIA_RANGE + '(?: ?, ?' + MEDIA_RANGE + '){0,40}$', 'i');

// Referer and Origin say where the browser came from. A private or local address there is ordinary
// (an intranet page, a development server, a link in an internal wiki), so the rules that look for
// internal addresses do not apply to these two headers. Metadata addresses and attack-tool callback
// domains are still looked for, and so is every other kind of payload.
const REFERRER_HEADERS = new Set(['referer', 'origin']);
const REFERRER_SKIP = new Set(['ssrf.internal-url', 'ssrf.obfuscated-ip', 'ssrf.wildcard-dns']);
const REFERRER_SKIP_MERGED = new WeakMap();
function referrerSkip(routeSkip) {
  if (routeSkip === null) return REFERRER_SKIP;
  let merged = REFERRER_SKIP_MERGED.get(routeSkip);
  if (merged === undefined) { merged = new Set([...routeSkip, ...REFERRER_SKIP]); REFERRER_SKIP_MERGED.set(routeSkip, merged); }
  return merged;
}

const GUARDS = new Set();

/** Merge a per-server WebSocket override, keeping whichever value is stricter. */
function tightenWs(base, over) {
  const out = Object.assign({}, base);
  if (over.maxMessageBytes !== undefined && over.maxMessageBytes !== null) out.maxMessageBytes = Math.min(base.maxMessageBytes, over.maxMessageBytes);
  if (over.messages !== undefined && over.messages !== null) out.messages = Math.min(base.messages, over.messages);
  if (over.maxConnectionsPerIp !== undefined && over.maxConnectionsPerIp !== null) {
    out.maxConnectionsPerIp = base.maxConnectionsPerIp === 0 ? over.maxConnectionsPerIp : Math.min(base.maxConnectionsPerIp, over.maxConnectionsPerIp);
  }
  if (over.inspect === false) out.inspect = false;
  if (over.requireOrigin === true) out.requireOrigin = true;
  return out;
}

/**
 * The weight of an already-decoded message (Socket.IO event arguments, structured data),
 * counted without serialising it. Stops as soon as the cap is exceeded.
 * @returns {number} bytes, at most `cap + 1`
 */
function messageSize(value, cap) {
  let total = 0;
  const stack = [value];
  let steps = 0;
  while (stack.length !== 0 && total <= cap && steps < 20000) {
    const v = stack.pop();
    steps++;
    if (typeof v === 'string') total += Buffer.byteLength(v);
    else if (typeof v === 'number' || typeof v === 'boolean') total += 8;
    else if (Buffer.isBuffer(v)) total += v.length;
    else if (ArrayBuffer.isView(v)) total += v.byteLength;
    else if (Array.isArray(v)) { total += 2; for (let i = 0; i < v.length && i < 20000; i++) stack.push(v[i]); }
    else if (v !== null && typeof v === 'object') {
      for (const k of Object.keys(v)) { total += k.length + 3; stack.push(v[k]); if (total > cap) break; }
    }
  }
  return total;
}
// Reasons for which safePath() refuses a path that are attempts to leave the base directory, and their strike points.
const HOSTILE_PATH = new Map([['path.traversal', 5], ['path.null-byte', 5], ['path.absolute', 2], ['path.symlink-escape', 2]]);
const ERR_CTX = Symbol('ironwall.error.context');
const HOOK = Symbol.for('ironwall.rejection-hook');

/** The error a runtime guard throws into application code when it stops an operation. */
class IronwallError extends Error {
  constructor(reason, message) {
    super(message || 'Request blocked');
    this.name = 'IronwallError';
    this.code = 'IRONWALL_BLOCKED';
    this.reason = reason;
    this.status = 403;
    this.statusCode = 403;
    this.expose = false;
    // Error handlers often print the stack. This one must not reveal file paths.
    this.stack = 'IronwallError: ' + this.message;
    // Remember which request this belongs to, so that it can still be answered if the error is never caught.
    for (const g of GUARDS) {
      const ctx = g.als.getStore();
      if (ctx) { Object.defineProperty(this, ERR_CTX, { value: { guard: g, ctx }, enumerable: false }); break; }
    }
  }
}

/**
 * Application code that awaits a guarded operation without a try/catch turns a blocked attack into
 * an unhandled rejection, which by default ends the process. An attacker must not be able to do
 * that, so rejections that are ours are absorbed (and the request is answered with the refusal).
 * Every other unhandled rejection keeps the behaviour it would have had without this hook.
 */
function installRejectionHook() {
  if (process[HOOK]) return;
  Object.defineProperty(process, HOOK, { value: true, enumerable: false });
  const flag = process.execArgv.concat((process.env.NODE_OPTIONS || '').split(/\s+/)).find((a) => a.startsWith('--unhandled-rejections='));
  const mode = flag ? flag.split('=')[1] : 'throw';
  process.on('unhandledRejection', function ironwallRejectionHook(reason) {
    if (reason !== null && typeof reason === 'object' && reason.code === 'IRONWALL_BLOCKED') {
      const link = reason[ERR_CTX];
      if (link && link.ctx.res !== null && link.ctx.forced !== null && !link.ctx.refused && link.ctx.mode === 'block') {
        try { link.guard._refuse(link.ctx, link.ctx.forced); } catch (_) { /* nothing left to do */ }
      }
      return;
    }
    if (process.listenerCount('unhandledRejection') > 1) return; // the application has its own policy
    if (mode === 'none') return;
    if (mode === 'warn' || mode === 'warn-with-error-code') {
      process.emitWarning('Unhandled promise rejection: ' + (reason instanceof Error ? reason.stack : String(reason)), 'UnhandledPromiseRejectionWarning');
      if (mode === 'warn-with-error-code') process.exitCode = 1;
      return;
    }
    if (reason instanceof Error) throw reason;
    const err = new Error('This error originated either by throwing inside of an async function without a catch block, or by rejecting a promise which was not handled with .catch(). The promise rejected with the reason "' + String(reason) + '".');
    err.code = 'ERR_UNHANDLED_REJECTION';
    throw err;
  });
}

/** Stand-in for a response object when all there is to answer on is a raw socket (protocol upgrades). */
function socketResponse(socket) {
  const headers = new Map();
  return {
    statusCode: 200, headersSent: false, writableEnded: false, destroyed: false,
    setHeader(k, v) { headers.set(String(k).toLowerCase(), [k, v]); return this; },
    getHeader(k) { const e = headers.get(String(k).toLowerCase()); return e ? e[1] : undefined; },
    getHeaderNames() { return Array.from(headers.keys()); },
    removeHeader(k) { headers.delete(String(k).toLowerCase()); },
    writeHead(status) { this.statusCode = status; return this; },
    write() { return true; },
    end(payload) {
      if (this.writableEnded) return this;
      this.writableEnded = true; this.headersSent = true;
      const reason = { 400: 'Bad Request', 403: 'Forbidden', 405: 'Method Not Allowed', 408: 'Request Timeout', 413: 'Payload Too Large', 421: 'Misdirected Request', 429: 'Too Many Requests', 431: 'Request Header Fields Too Large' }[this.statusCode] || 'Forbidden';
      let head = 'HTTP/1.1 ' + this.statusCode + ' ' + reason + '\r\nConnection: close\r\n';
      for (const [k, v] of headers.values()) head += k + ': ' + String(v).replace(/[\r\n]/g, ' ') + '\r\n';
      try {
        if (socket.writable) socket.end(head + '\r\n' + (payload || ''));
        else socket.destroy();
      } catch (_) { try { socket.destroy(); } catch (e) { /* already gone */ } }
      return this;
    }
  };
}

class Guard extends EventEmitter {
  /** @param {object} [options] see docs/CONFIGURATION.md */
  constructor(options) {
    super();
    const cfg = resolveConfig(options);
    this.cfg = cfg;
    this.engine = new Engine({ level: cfg.level, disable: cfg.rules.disable, extraRules: cfg.rules.extra });
    const maxKeys = cfg.ban ? cfg.ban.maxTracked : 100000;
    this.limiter = cfg.rateLimit ? new WindowCounter(cfg.rateLimit.windowMs, maxKeys) : null;
    this.authFails = cfg.authLimit ? new WindowCounter(cfg.authLimit.windowMs, maxKeys) : null;
    this.authTries = cfg.authLimit ? new WindowCounter(cfg.authLimit.windowMs, maxKeys) : null;
    this.accountFails = cfg.authLimit ? new WindowCounter(cfg.authLimit.windowMs, maxKeys) : null;
    this.notFound = cfg.probeLimit ? new WindowCounter(cfg.probeLimit.windowMs, maxKeys) : null;
    this.denied = cfg.probeLimit ? new WindowCounter(cfg.probeLimit.windowMs, maxKeys) : null;
    this.routeLimiters = cfg.routes.map((r) => (r.rateLimit ? new WindowCounter(r.rateLimit.windowMs, maxKeys) : null));
    this.wsMessages = cfg.websocket ? new WindowCounter(cfg.websocket.windowMs, maxKeys) : null;
    this.aiCrawlerLimiter = cfg.aiCrawlers.mode === 'limit' ? new WindowCounter(cfg.aiCrawlers.windowMs, maxKeys) : null;
    this.conversations = cfg.llm !== null && cfg.llm.conversation !== null
      ? new llm.Conversations({ halfLife: cfg.llm.conversation.halfLifeMs, threshold: cfg.llm.conversation.threshold, maxKeys: cfg.llm.conversation.maxKeys })
      : null;
    this.wsConnections = new Gauge(maxKeys);
    this.connections = new Gauge(maxKeys);
    this.reputation = cfg.ban ? new Reputation({ strikeLimit: cfg.ban.strikeLimit, halfLifeMs: cfg.ban.halfLifeMs, banDurationsMs: cfg.ban.durationsMs, maxKeys }) : null;
    this.als = new AsyncLocalStorage();
    /** Set when a runtime guard (database, shell, files, outbound) is installed; requests then carry their inputs along. */
    this.raspActive = false;
    // The one runtime guard the firewall cannot install for itself: it needs the client object.
    this.dbProtected = false;
    this.counters = { requests: 0, blocked: 0, guarded: 0, monitored: 0, rateLimited: 0, bannedHits: 0, bans: 0, faults: 0, websocketMessages: 0 };
    this._buf = [];
    this._cleanHeaders = new CleanCache(2048);
    this._cleanNames = new CleanCache(2048);
    this._cleanCookies = new CleanCache(4096); // a user sends the same cookies with every request
    this._cleanReferrers = new CleanCache(2048); // judged with fewer rules, so kept apart from the other headers
    this._warned = new Set();
    this._logWindow = 0;
    this._logCount = 0;
    this._logDropped = 0;
    this._budgets = new Map();
    this._costBudgets = new Map();
    this._sockets = new Map(); // rate key -> Set of live WebSocket-like connections, closed when the source is banned
    this._protoBaseline = new Set();
    // eslint-disable-next-line guard-for-in
    for (const k in PROBE) this._protoBaseline.add(k);
    const wsCfg = cfg.websocket;
    this._wsOrigins = {
      origins: new Set([...(wsCfg && wsCfg.originSet ? wsCfg.originSet : []), ...(cfg.csrf ? cfg.csrf.origins : [])]),
      hostMatch: (host) => (wsCfg !== null && wsCfg.originHosts !== null && wsCfg.originHosts(host)) || (cfg.csrf !== null && cfg.csrf.hostMatch !== null && cfg.csrf.hostMatch(host))
    };
    this.policy = new Policy(cfg);
    // The two decisions risk makes on its own. They are rules like any other, so a team can
    // move them per route or switch them off, and so they appear in the report.
    this.policy.register([
      { id: 'risk.guard', title: 'accumulated risk, strong enough to ask for a check', spec: 'SCORE-03', certainty: 'strong', weight: 0, category: 'risk', status: 429, strikes: 0 },
      { id: 'risk.block', title: 'accumulated risk, beyond doubt for this route', spec: 'SCORE-03', certainty: 'confirmed', weight: 0, category: 'risk', status: 0, strikes: 2 },
      { id: 'guard.check-failed', title: 'a check could not run on a critical route', spec: 'SELF-14', certainty: 'confirmed', weight: 0, category: 'fault', status: 503, strikes: 0 }
    ], 'core');
    // The runtime guards' own rules, each with the certainty it was written with. Without this
    // their ids are only matched by the pattern family that shares the prefix ("path.*",
    // "proto.*", "deser.*", ...), and every one of those blocks - so a guard rule whose
    // certainty is 'app', one that cannot know whether what it saw is wrong, would refuse a
    // request it is only meant to record. lib/rasp/finding.js reads the state from here.
    this.policy.register(RASP_RULES, 'rasp');
    // What the bytes of an uploaded file may be. Same reason: without their own descriptors
    // these ids inherit the "upload.*" family, which blocks, and a file whose type simply does
    // not match its name would be refused rather than recorded.
    this.policy.register(files.RULES, 'core');
    // What an uploaded file may contain. Keyed by this firewall's limits object, which is what
    // the multipart inspector is given (lib/body.js), and released by close().
    if (cfg.uploads !== null && cfg.uploads.scanContent === true) files.bind(cfg.limits, cfg.uploads.scan);
    this.challenge = new Challenge(this);
    // Set by the `real` module: what a field name says about its value (a password is never
    // scanned, never logged). Null until that module is there, and read on the body hot path,
    // so it stays one property.
    this.fields = null;
    this.modules = new Modules(this, cfg.moduleOptions);
    // A sweep that throws must not become an uncaught exception in somebody's server.
    this._sweeper = setInterval(() => { try { this._sweep(); } catch (e) { this._internalError(e, 'sweep'); } }, 30000);
    if (typeof this._sweeper.unref === 'function') this._sweeper.unref();
    if (cfg.runtime !== null) this._installRuntime(cfg.runtime);
    GUARDS.add(this);
  }

  /**
   * Install the runtime guards that need nothing from the application, so that one line in a
   * server also covers where a request value ends up: a shell, a file path, an outbound
   * destination. Each one checks the operation against the values that arrived with the
   * current request, and does nothing at all outside one. The database guard is not here: it
   * needs the client object (wall.protectDb(client)).
   *
   * The modules are required here rather than at the top of the file because each of them
   * requires this one back.
   */
  _installRuntime(runtime) {
    // What another firewall in this process has already wrapped. Its settings are left alone:
    // the last call decides, and a second firewall starting up is not a decision anybody made.
    const already = (name) => {
      try {
        if (name === 'shell') return require('child_process')[Symbol.for('ironwall.shell')] !== undefined;
        if (name === 'fs') return require('fs')[Symbol.for('ironwall.fs')] !== undefined;
        return require('http')[Symbol.for('ironwall.outbound')] !== undefined;
      } catch (_) { return false; }
    };
    const install = (name, load, opts) => {
      if (opts === null) return;
      try {
        // Already wrapped and nothing to say about it. The wrappers find the firewall through
        // the request that is running, so this one only needs the context switched on.
        if (Object.keys(opts).length === 0 && already(name)) { this._enableRasp(); return; }
        load()(this, opts);
      } catch (e) {
        // A runtime that will not let its own modules be wrapped must not stop the firewall:
        // the request checks are the larger half and they do not depend on this.
        this._internalError(e, 'runtime.' + name);
        this._warnOnce('runtime-' + name, 'the ' + name + ' runtime guard could not be installed (' + (e && e.message ? e.message : e) + '); requests are still inspected. Set runtime: { ' + name + ': false } to stop trying.');
      }
    };
    install('shell', () => require('./rasp/shell').protectShell, runtime.shell);
    install('fs', () => require('./rasp/path').protectFs, runtime.fs);
    install('outbound', () => require('./rasp/outbound').protectOutbound, runtime.outbound);
  }

  /**
   * Run every module's startup checks, once. Called when a protected server starts listening,
   * by the first request otherwise, and by anybody who asks for the report.
   * @returns {Report}
   */
  startup() {
    if (this._startup !== undefined) return this._startup;
    const report = new Report();
    this._startup = report;
    this.modules.start(report);
    this.emit('startup', report);
    return report;
  }

  /** Switch on what the runtime guards need: requests carry their values along and remember their context. */
  _enableRasp() {
    this.raspActive = true;
    if (this.cfg.rejectionHook) installRejectionHook();
  }

  // -----------------------------------------------------------------------------------------
  // Entry points
  // -----------------------------------------------------------------------------------------

  /**
   * Inspect an HTTP request. `next` runs when the request may proceed; otherwise the
   * refusal has been written and `next` is never called.
   * @param {object} [hooks] { onRefuse() } - told right before a refusal is written
   */
  handle(req, res, next, hooks) {
    if (this.cfg.mode === 'off' || req[SEEN] === true) return next();
    req[SEEN] = true;
    if (this.counters.requests++ === 0 && this._startup === undefined) setImmediate(() => { try { this.startup(); } catch (e) { this._internalError(e, 'startup'); } });
    let ctx = null;
    try {
      ctx = this._context(req, res);
      if (hooks) {
        if (typeof hooks.onRefuse === 'function') ctx.onRefuse = hooks.onRefuse;
        if (hooks.noHold === true) ctx.noHold = true;
      }
      req[CTX] = ctx;
      let verdict = this._inspectHead(ctx);
      if (verdict === ANSWERED) return undefined;
      if (verdict !== null && this._decide(ctx, verdict)) return undefined;
      if (!ctx.skipped && !ctx.allowlisted) {
        if (this.modules.head(ctx) !== null) return undefined;
        if (ctx.risk !== 0 && this._decideRisk(ctx)) return undefined;
      }
      installResponseHooks(this, ctx);
      if (this.raspActive) this._bindEmitter(req, ctx);
    } catch (e) {
      return this._fault(e, ctx, req, res, next);
    }
    const proceed = () => {
      if (ctx.proceeded) return undefined;
      ctx.proceeded = true;
      try {
        return this.raspActive ? this.als.run(ctx, next) : next();
      } catch (e) {
        // The application threw. A refusal it did not catch is answered here. Anything else is its own
        // error and travels on exactly as it would without ironwall.
        if (this._absorb(e, ctx)) return undefined;
        ctx.appThrew = true;
        throw e;
      }
    };
    try {
      this._inspectBody(ctx, proceed);
    } catch (e) {
      if (ctx.appThrew) throw e;
      this._fault(e, ctx, req, res, proceed);
    }
    return undefined;
  }

  /**
   * A refusal from a runtime guard (or from safePath/checkSql) escaped the application's own error
   * handling. Answer the request it belongs to instead of letting the error become an uncaught exception.
   * @returns {boolean} true when the error was a refusal and has been dealt with
   */
  _absorb(e, ctx) {
    if (e === null || typeof e !== 'object' || e.code !== 'IRONWALL_BLOCKED') return false;
    const link = e[ERR_CTX];
    const target = link && link.ctx ? link.ctx : ctx;
    if (!target || target.res === null) return false;
    // The request may belong to another ironwall instance in the same process; it answers in its own way.
    const owner = link && link.guard ? link.guard : this;
    try {
      if (!target.refused) {
        owner._refuse(target, target.forced !== null ? target.forced : { id: typeof e.reason === 'string' ? e.reason : 'guard.refused', status: 403, strikes: 0, detail: '' });
      }
    } catch (err) { this._internalError(err, 'absorb'); }
    return true;
  }

  /**
   * Inspect a protocol upgrade (WebSocket handshake). `proceed` runs when it may continue;
   * otherwise an HTTP refusal has been written to the socket and the socket closed.
   */
  upgrade(req, socket, proceed) {
    if (this.cfg.mode === 'off' || req[SEEN] === true) return proceed();
    req[SEEN] = true;
    this.counters.requests++;
    let ctx = null;
    try {
      ctx = this._context(req, socketResponse(socket));
      ctx.upgrade = true;
      req[CTX] = ctx;
      let verdict = this._inspectHead(ctx);
      if (verdict === ANSWERED) return undefined;
      if (verdict === null && !ctx.skipped && !ctx.allowlisted) verdict = this._wsHandshake(ctx);
      if (verdict !== null && this._decide(ctx, verdict)) return undefined;
      if (!ctx.skipped && !ctx.allowlisted && this.modules.head(ctx) !== null) return undefined;
    } catch (e) {
      this._internalError(e, 'upgrade');
      if (!this.cfg.failOpen) { try { socket.destroy(); } catch (_) { /* already gone */ } return undefined; }
    }
    return proceed();
  }

  /** Inspect one value outside the request flow. @returns {{score: number, blocked: boolean, matches: object[]}} */
  check(value, location) {
    const out = [];
    const score = this.engine.scan(String(value), LOCATIONS[location || 'body'] || LOC.BODY, false, out, null);
    return { score, blocked: score >= this.cfg.blockScore, matches: out.map((m) => ({ rule: m.id, score: m.score, match: m.match })) };
  }

  /**
   * Inspect arbitrary structured data (a queue message, an RPC payload, a parsed body) with the
   * same rules and limits as a JSON request body.
   * @returns {{blocked: boolean, reason: string|null, score: number, matches: object[]}}
   */
  checkData(data) {
    const ctx = this._miniContext(null);
    let verdict = null;
    try {
      verdict = typeof data === 'string' ? this._scan(ctx, data, LOC.BODY, false, '') : body.inspectValue(this, ctx, data);
    } catch (e) { this._internalError(e, 'checkData'); }
    return { blocked: verdict !== null, reason: verdict !== null ? verdict.id : null, score: ctx.total, matches: ctx.matches || [] };
  }

  /** Run `fn` with `req` as the current request for the runtime guards (needed by promise-based frameworks). */
  runInContext(req, fn) {
    const ctx = req && req[CTX];
    return ctx && this.raspActive ? this.als.run(ctx, fn) : fn();
  }

  // -----------------------------------------------------------------------------------------
  // Head inspection
  // -----------------------------------------------------------------------------------------

  _context(req, res) {
    const client = protocol.resolveClient(req, this.cfg);
    const ip = client.ip;
    return {
      req, res, now: Date.now(), client,
      ip: ip !== null ? ip.s : '', ipObj: ip, ipKey: rateKey(ip),
      // Counted per address (rate limits, strikes, bans)? Not when the address is a proxy or an internal service.
      limited: ip !== null && !client.infra && (this.cfg.limitPrivate || !PRIVATE_CLASSES.has(classify(ip))),
      path: '', query: '', pathDecoded: '', pathLower: '', host: '', hostHeader: '', secure: false,
      route: null, mode: this.cfg.mode, blockScore: this.cfg.blockScore, totalBlockScore: this.cfg.totalBlockScore, skipRules: null,
      total: 0, matches: null, incident: '', redirectCandidates: null, redirectCandidatesTruncated: false,
      // tier: how much a mistake on this route costs; signals and risk: findings that did not decide alone
      tier: this.cfg.defaultTier, signals: null, risk: 0, bodyData: undefined, bodyText: null, bodyKind: '', state: null,
      inputs: this.raspActive ? [] : null, inputIndex: null, selfRefs: null, secretValues: null,
      hasCredentials: false, isGraphql: false, isLlm: false, isAuthRoute: false, account: '',
      llm: null, llmCfg: null, llmFindings: null, llmScore: 0, llmStrings: 0,
      // The budget starts with the request, not with the first body inspector: the head is scanned
      // first, and a multipart upload never reaches one.
      bodyLimit: this.cfg.limits.body, uploadLimit: this.cfg.limits.upload, deadline: performance.now() + this.cfg.limits.inspectMs,
      basicUser: '', jwtHeader: null, allowlisted: false, skipped: false, proceeded: false, refused: false,
      forced: null, onRefuse: null, upgrade: false, noHold: false, appThrew: false
    };
  }

  /** A context for data that did not arrive as an HTTP request (WebSocket messages, checkData). */
  _miniContext(base) {
    return {
      req: base ? base.req : null, res: null, now: Date.now(), client: base ? base.client : null,
      ip: base ? base.ip : '', ipObj: base ? base.ipObj : null, ipKey: base ? base.ipKey : 'unknown',
      limited: base ? base.limited : false,
      path: base ? base.path : '', query: '', pathDecoded: base ? base.pathDecoded : '', pathLower: base ? base.pathLower : '',
      host: base ? base.host : '', hostHeader: base ? base.hostHeader : '', secure: base ? base.secure : false,
      route: base ? base.route : null, mode: base ? base.mode : this.cfg.mode, blockScore: base ? base.blockScore : this.cfg.blockScore,
      totalBlockScore: base ? base.totalBlockScore : this.cfg.totalBlockScore,
      skipRules: base ? base.skipRules : null,
      total: 0, matches: null, incident: '', redirectCandidates: null, redirectCandidatesTruncated: false,
      tier: base ? base.tier : this.cfg.defaultTier, signals: null, risk: 0, bodyData: undefined, bodyText: null, bodyKind: '', state: null,
      inputs: this.raspActive ? [] : null, inputIndex: null, selfRefs: null, secretValues: null,
      hasCredentials: false, isGraphql: false, isAuthRoute: false, account: '',
      isLlm: base ? base.isLlm === true : false, llmCfg: base ? base.llmCfg : null,
      llm: null, llmFindings: null, llmScore: 0, llmStrings: 0,
      bodyLimit: this.cfg.limits.body, uploadLimit: this.cfg.limits.upload, deadline: performance.now() + this.cfg.limits.inspectMs,
      basicUser: '', jwtHeader: null, allowlisted: false, skipped: false, proceeded: true, refused: false,
      forced: null, onRefuse: null, upgrade: true, noHold: false, appThrew: false
    };
  }

  /**
   * An allowlist entry with an end date is honoured only while it is in date, and a long-running
   * process would otherwise keep the startup answer for ever. Almost no deployment has such an
   * entry, so nothing is read and no clock is consulted unless one exists.
   * @returns {boolean} true when the address only matched an entry that has since expired
   */
  _allowlistExpired(ctx) {
    const expiring = this.cfg.allowlistExpiring;
    if (expiring.length === 0) return false;
    const now = ctx.now;
    for (let i = 0; i < expiring.length; i++) {
      const e = expiring[i];
      if (e.expires <= now && e.set.hasParsed(ctx.ipObj)) return true;
    }
    return false;
  }

  /**
   * Everything that can be judged before the body: limits, protocol, then the rule engine over
   * the path, the query, every header and every cookie.
   * @returns {object|null} verdict, or ANSWERED when the request has already been answered
   */
  _inspectHead(ctx) {
    // The engine watches the clock only while a deadline is armed, and the whole head is scanned
    // before any body inspector arms one. It is disarmed again on the way out: a deadline left in
    // the past would cut short the first window of every later long scan.
    this.engine.deadline = ctx.deadline;
    this.engine.timedOut = false;
    try {
      const verdict = this._head(ctx);
      if (verdict === null && this.engine.timedOut) return { id: 'limit.inspection-budget', status: 413, strikes: 5, detail: '' };
      return verdict;
    } finally {
      this.engine.timedOut = false;
      this.engine.deadline = 0;
    }
  }

  /** @returns {object|null} verdict, or ANSWERED when the request has already been answered */
  _head(ctx) {
    const cfg = this.cfg;
    const req = ctx.req;
    const now = ctx.now;
    const headers = req.headers;
    // A finding that does not end the request must not end this walk either. When the rule is only
    // learning, or the request is not in block mode, `_decide` lets it through, and every check
    // below the finding - cookies, CSRF, the GraphQL analysis - would otherwise be skipped: one
    // decoy header matching a learning rule would be enough to switch CSRF off. So each rule
    // finding is judged where it is raised, the way the module chain does it, and only an answered
    // request stops the walk.
    const judge = (finding) => finding !== null && this._decide(ctx, finding);

    if (cfg.allowlist.size !== 0 && cfg.allowlist.hasParsed(ctx.ipObj) && !this._allowlistExpired(ctx)) {
      ctx.allowlisted = true;
      this._routeInfo(ctx);
      return null;
    }
    let v = protocol.checkOriginLock(req, ctx, cfg);
    if (v !== null) return v;
    // A client that is already known tells an attacker nothing: same answer, same length, no countdown.
    if (cfg.blocklist.size !== 0 && cfg.blocklist.hasParsed(ctx.ipObj)) return { id: 'ip.blocklisted', status: 403, strikes: 0, detail: '', quiet: true, uniform: true };
    if (this.reputation !== null) {
      if (this.reputation.bannedUntil(ctx.ipKey, now) !== 0) return { id: 'ip.banned', status: 403, strikes: 0, detail: '', quiet: true, uniform: true };
    }

    v = protocol.checkProtocol(req, ctx, cfg);
    if (v !== null) return v;
    ctx.secure = protocol.isSecure(req, ctx.client);
    this._routeInfo(ctx);
    if (ctx.skipped) return null;
    // Modules that must run before anything is counted or scanned (credential gates, bypass headers).
    // A finding that only records must not hide the checks below it, so the chain judges each one
    // where it is raised and only stops when the request has been answered.
    if (this.modules.pre(ctx) !== null) return ANSWERED;
    const route = ctx.route;
    const path = ctx.pathDecoded;
    const pathLower = ctx.pathLower;

    // ---- rate limits -------------------------------------------------------------------------
    // A client whose address is unknown, or is really a proxy, cannot be told apart from the others,
    // so it is not counted against them.
    const known = ctx.limited;
    if (!known || cfg.trustProxy.auto) this._proxyHint(ctx, headers);
    if (known && this.limiter !== null && !(route !== null && route.rateLimit === false)) {
      const r = this.limiter.hit(ctx.ipKey, cfg.rateLimit.max, now);
      if (!r.allowed) return { id: 'rate.limit', status: 429, strikes: 1, detail: '', retryAfter: r.resetMs };
    }
    if (known && route !== null && route.rateLimit) {
      const r = this.routeLimiters[route.index].hit(ctx.ipKey, route.rateLimit.max, now);
      if (!r.allowed) return { id: 'rate.route-limit', status: 429, strikes: 1, detail: '', retryAfter: r.resetMs };
    }
    if (cfg.authLimit !== null && !NO_BODY_METHODS.has(req.method) && cfg.authLimit.match(path, pathLower)) {
      ctx.isAuthRoute = true;
      const al = cfg.authLimit;
      if (!known) { /* per-address counters do not apply */ } else
      if (this.authFails.peek(ctx.ipKey, now) >= al.max) return { id: 'auth.too-many-failures', status: 429, strikes: 1, detail: '', retryAfter: al.windowMs };
      if (known && al.attempts > 0 && !this.authTries.hit(ctx.ipKey, al.attempts, now).allowed) return { id: 'auth.too-many-attempts', status: 429, strikes: 1, detail: '', retryAfter: al.windowMs };
    }

    // ---- scanners and bots ---------------------------------------------------------------------
    const ua = headers['user-agent'];
    if (cfg.scanner !== null) {
      if (cfg.scanner.paths && !(cfg.scanner.allow !== null && cfg.scanner.allow(path, pathLower))) {
        const id = scanner.scannerPath(pathLower, cfg.scanner.scriptExt);
        if (id !== null && judge({ id, status: 0, strikes: 5, detail: '' })) return ANSWERED;
      }
      if (cfg.scanner.userAgents && typeof ua === 'string') {
        const tool = scanner.attackTool(ua);
        if (tool !== null && judge({ id: 'scanner.tool', status: 0, strikes: 10, detail: tool })) return ANSWERED;
      }
    }
    if (ua === undefined || ua === '') {
      if (cfg.emptyUserAgent === 'block' && judge({ id: 'bot.empty-user-agent', status: 0, strikes: 1, detail: '' })) return ANSWERED;
    } else if (cfg.aiCrawlers.mode !== 'allow') {
      const bot = scanner.aiCrawlerName(ua);
      if (bot !== null && !cfg.aiCrawlers.allow.has(bot.toLowerCase())) {
        if (cfg.aiCrawlers.mode === 'block') {
          if (judge({ id: 'bot.ai-crawler', status: 0, strikes: 0, detail: bot })) return ANSWERED;
        } else {
          const key = ctx.ipKey + '|' + bot;
          if (this.aiCrawlerLimiter !== null && !this.aiCrawlerLimiter.hit(key, cfg.aiCrawlers.max, now).allowed
            && judge({ id: 'bot.ai-crawler-limit', status: 429, strikes: 0, detail: bot, retryAfter: cfg.aiCrawlers.windowMs })) return ANSWERED;
        }
      }
    }

    // ---- rule engine: path, query, headers, cookies ------------------------------------------------
    if (judge(this._scan(ctx, ctx.path, LOC.PATH, false, 'path'))) return ANSWERED;
    if (ctx.query.length !== 0 && judge(body.inspectPairs(this, ctx, ctx.query, LOC.QUERY, cfg.limits))) return ANSWERED;
    if (cfg.inspectHeaders) {
      for (const name in headers) {
        if (name === 'cookie') continue;
        const value = headers[name];
        if (typeof value === 'string') {
          if (name === 'accept' && value.length <= 1024 && PLAIN_ACCEPT.test(value)) continue;
          if (judge(this._scan(ctx, value, LOC.HEADER, false, name))) return ANSWERED;
          if (ctx.isLlm && ctx.llmCfg.scanHeaders && judge(this._llmValue(ctx, value, 'header.' + name))) return ANSWERED;
        } else if (Array.isArray(value)) {
          for (let i = 0; i < value.length; i++) {
            if (judge(this._scan(ctx, String(value[i]), LOC.HEADER, false, name))) return ANSWERED;
          }
        }
      }
      const cookie = headers.cookie;
      if (typeof cookie === 'string' && cookie.length !== 0 && judge(this._cookies(ctx, cookie))) return ANSWERED;
      if (ctx.jwtHeader !== null) {
        for (const k of Object.keys(ctx.jwtHeader)) {
          const val = ctx.jwtHeader[k];
          if (typeof val === 'string' && judge(this._scan(ctx, val, LOC.HEADER, false, 'jwt.' + k))) return ANSWERED;
        }
      }
      if (ctx.basicUser.length !== 0 && judge(this._scan(ctx, ctx.basicUser, LOC.HEADER, false, 'authorization.user'))) return ANSWERED;
    }

    // ---- cross-site request forgery -------------------------------------------------------------------
    if (cfg.csrf !== null && !(route !== null && route.csrf === false) && judge(checkCsrf(req, ctx, cfg.csrf))) return ANSWERED;

    // ---- GraphQL over GET ------------------------------------------------------------------------------
    if (ctx.isGraphql && ctx.query.length !== 0 && ctx.query.indexOf('query=') !== -1) {
      const m = /(?:^|&)query=([^&]*)/.exec(ctx.query);
      if (m !== null) {
        const lim = route !== null && route.graphql && typeof route.graphql === 'object' ? Object.assign({}, cfg.graphql, route.graphql) : cfg.graphql;
        const vars = /(?:^|&)variables=([^&]*)/.exec(ctx.query);
        const opName = /(?:^|&)operationName=([^&]*)/.exec(ctx.query);
        const ext = /(?:^|&)extensions=([^&]*)/.exec(ctx.query);
        const r = graphql.analyzeOperation({
          query: decodeForm(m[1]),
          variables: vars === null ? undefined : decodeForm(vars[1]),
          operationName: opName === null ? undefined : decodeForm(opName[1]),
          extensions: ext === null ? undefined : decodeForm(ext[1])
        }, lim);
        if (!r.ok && judge({ id: r.reason, status: 400, strikes: 3, detail: '' })) return ANSWERED;
      }
    }
    return null;
  }

  _routeInfo(ctx) {
    const cfg = this.cfg;
    if (ctx.pathDecoded === '') ctx.pathDecoded = (ctx.req.url || '').split('?')[0];
    const path = ctx.pathDecoded;
    const pathLower = ctx.pathLower = path.toLowerCase();
    const headers = ctx.req.headers;
    ctx.hasCredentials = headers.cookie !== undefined || headers.authorization !== undefined;
    if (cfg.skip !== null && cfg.skip(path, pathLower)) { ctx.skipped = true; return; }
    const routes = cfg.routes;
    for (let i = 0; i < routes.length; i++) {
      const r = routes[i];
      if (r.methods !== undefined && !r.methods.has(ctx.req.method)) continue;
      if (!r.match(path, pathLower)) continue;
      ctx.route = r;
      if (r.skip) { ctx.skipped = true; return; }
      if (r.tier !== undefined) ctx.tier = r.tier;
      if (r.mode !== undefined) ctx.mode = r.mode;
      if (ctx.mode === 'off') { ctx.skipped = true; return; }
      if (r.blockScore !== undefined) { ctx.blockScore = r.blockScore; ctx.totalBlockScore = r.blockScore * 2; }
      if (r.skipRules !== null) ctx.skipRules = r.skipRules;
      if (r.limits) {
        if (r.limits.body !== undefined) ctx.bodyLimit = r.limits.body;
        if (r.limits.upload !== undefined) ctx.uploadLimit = r.limits.upload;
      }
      break;
    }
    ctx.isGraphql = cfg.graphql !== null && (cfg.graphql.match(path, pathLower) || (ctx.route !== null && !!ctx.route.graphql));
    ctx.isLlm = cfg.llm !== null && ((cfg.llm.match !== null && cfg.llm.match(path, pathLower)) || (ctx.route !== null && ctx.route.llm !== undefined && ctx.route.llm !== false));
    if (ctx.isLlm) ctx.llmCfg = this._llmSettings(ctx.route);
  }

  _cookies(ctx, header) {
    let count = 0;
    let start = 0;
    const n = header.length;
    while (start < n) {
      let end = header.indexOf(';', start);
      if (end === -1) end = n;
      // Bounded by this cookie: indexOf from `start` would run to the end of the whole header
      // for every "="-less segment, which is quadratic on a header of "a;a;a;...".
      let eq = -1;
      for (let i = start; i < end; i++) { if (header.charCodeAt(i) === 61) { eq = i; break; } }
      if (eq !== -1) {
        if (++count > this.cfg.limits.cookies) return { id: 'protocol.too-many-cookies', status: 431, strikes: 2, detail: '' };
        let value = header.slice(eq + 1, end).trim();
        if (value.length > 1 && value.charCodeAt(0) === 34 && value.charCodeAt(value.length - 1) === 34) value = value.slice(1, -1);
        if (value.length !== 0) {
          const r = this._scan(ctx, value, LOC.COOKIE, false, header.slice(start, eq).trim());
          if (r !== null) return r;
        }
      }
      start = end + 1;
    }
    return null;
  }

  /**
   * Run one value through the rule engine and apply the scoring policy.
   * @returns {object|null} verdict when the request should be refused
   */
  _scan(ctx, value, loc, plus, param) {
    if (typeof value !== 'string') return null;
    const n = value.length;
    if (n === 0) return null;
    if (loc === LOC.NAME) {
      // Field names reach application code too (as object keys); only unusual ones can matter.
      if (ctx.inputs !== null && n >= 3 && !NAME_PLAIN.test(value)) ctx.inputs.push(plus ? decodeForm(value) : value);
    } else if (loc !== LOC.PATH) {
      if (ctx.inputs !== null && n >= 2) {
        // Headers that merely name this server are no evidence that the request chose an outbound destination,
        // unless a stranger can put anything there: from a public client only the host headers an
        // allowlist validates are believed, and Origin and Referer are nobody's word but the client's.
        if (loc === LOC.HEADER && SELF_HEADERS.has(param)
          && (classify(ctx.ipObj) !== 'public'
            || (this.cfg.allowedHosts !== null && HOST_SELF_HEADERS.has(param))
            || this._namesThisSite(ctx, value))) {
          if (ctx.selfRefs === null) ctx.selfRefs = new Set();
          ctx.selfRefs.add(ctx.inputs.length);
        }
        ctx.inputs.push(plus ? decodeForm(value) : value);
      }
      if ((loc === LOC.QUERY || loc === LOC.BODY) && n >= 4 && n <= 2048) {
        const c = value.charCodeAt(0);
        // values that could become a redirect target: "/...", "\...", "http...", "%2f..."
        if (c === 47 || c === 92 || c === 37 || ((c === 104 || c === 72) && (value.charCodeAt(1) | 32) === 116)) {
          if (ctx.redirectCandidates === null) ctx.redirectCandidates = [];
          // The list is capped so that a request cannot make the response check expensive. Past the
          // cap the request is not forgotten: it is remembered that there were more, because a
          // check that an attacker can switch off with sixteen throwaway parameters is no check.
          if (ctx.redirectCandidates.length < 16) ctx.redirectCandidates.push(plus ? decodeForm(value) : value);
          else ctx.redirectCandidatesTruncated = true;
        }
      }
    }
    // Short header values and field names that were clean before are clean now ("+" is left out because
    // its meaning depends on where the value came from).
    const referrer = loc === LOC.HEADER && REFERRER_HEADERS.has(param);
    const cache = n <= 256 && ctx.skipRules === null ? (loc === LOC.HEADER ? (referrer ? this._cleanReferrers : this._cleanHeaders) : (loc === LOC.NAME ? this._cleanNames : (loc === LOC.COOKIE ? this._cleanCookies : null))) : null;
    if (cache !== null && cache.has(value)) return null;
    const out = this._buf;
    out.length = 0;
    const score = this.engine.scan(value, loc, plus, out, referrer ? referrerSkip(ctx.skipRules) : ctx.skipRules);
    if (score === 0) {
      if (cache !== null && value.indexOf('+') === -1) cache.add(value);
      return null;
    }
    if (ctx.matches === null) ctx.matches = [];
    let top = out[0];
    for (let i = 0; i < out.length; i++) {
      const m = out[i];
      if (m.score > top.score) top = m;
      if (ctx.matches.length < 24) ctx.matches.push({ rule: m.id, score: m.score, location: LOC_NAMES[loc], parameter: logSafe(param || '', 60), match: logSafe(m.match, 96) });
    }
    ctx.total += score;
    if (score >= ctx.blockScore) return { id: top.id, status: 0, strikes: top.score >= 5 ? 5 : 3, detail: 'score ' + score };
    if (ctx.total >= ctx.totalBlockScore) return { id: 'rule.cumulative', status: 0, strikes: 3, detail: 'score ' + ctx.total };
    return null;
  }

  // -----------------------------------------------------------------------------------------
  // Body inspection
  // -----------------------------------------------------------------------------------------

  _inspectBody(ctx, proceed) {
    if (ctx.skipped || ctx.allowlisted || ctx.refused) return proceed();
    const req = ctx.req;
    const headers = req.headers;
    const parsed = req.body;
    // A framework has already read and parsed the body (the middleware was registered after the body parser).
    if (parsed !== undefined && parsed !== null && (req.readableEnded === true || req._body === true)) {
      let verdict = body.inspectParsed(this, ctx, parsed, headers);
      if (verdict === ANSWERED) return undefined; // a module answered while the buffer was inspected
      if (verdict === null) verdict = this._filesMeta(ctx, req);
      if (verdict === null) verdict = this._accountLock(ctx);
      if (verdict !== null && this._decide(ctx, verdict)) return undefined;
      // A Buffer has already been through inspectBuffer, which told the modules about the decoded
      // text; anything else is handed over as it was parsed.
      const parsedKind = typeof parsed === 'string' ? 'text' : (Buffer.isBuffer(parsed) ? null : 'json');
      if (parsedKind !== null && this.modules.hasBody && this.modules.body(ctx, parsed, parsedKind) !== null) return undefined;
      if (ctx.risk !== 0 && this._decideRisk(ctx)) return undefined;
      return proceed();
    }
    const cl = headers['content-length'];
    let hasBody = (cl !== undefined && cl !== '0') || headers['transfer-encoding'] !== undefined;
    if (!hasBody && req.httpVersionMajor === 2 && cl === undefined && !NO_BODY_METHODS.has(req.method)) {
      hasBody = !(req.stream && req.stream.endAfterHeaders === true);
    }
    if (!hasBody) return proceed();

    const kind = body.classifyContentType(headers['content-type']);
    const length = cl === undefined ? -1 : Number(cl);
    if (kind === 'multipart') return this._multipart(ctx, length, proceed);
    if (kind === 'binary' || kind === 'unknown') return this._opaque(ctx, length, proceed);
    if (length > ctx.bodyLimit && this._decide(ctx, { id: 'body.too-large', status: 413, strikes: 1, detail: '' })) return undefined;
    const inspect = (buf) => body.inspectBuffer(this, ctx, buf, kind, headers);
    if (ctx.noHold) {
      this._watch(ctx, ctx.bodyLimit, ctx.bodyLimit, inspect);
      return proceed();
    }
    return this._hold(ctx, ctx.bodyLimit, proceed, inspect);
  }

  /** Hold the body, inspect it, then release it to the application. */
  _hold(ctx, limit, proceed, inspect) {
    const req = ctx.req;
    const soft = ctx.mode !== 'block';
    const held = body.gather(req, limit, this.cfg.limits.bodyTimeoutMs, soft, (err, buf, release) => {
      if (err !== null) {
        if (err === 'aborted') return;
        const verdict = err === 'too-large' ? { id: 'body.too-large', status: 413, strikes: 1, detail: '' } : { id: 'body.timeout', status: 408, strikes: 1, detail: '' };
        this._report(ctx, verdict, true);
        if (soft) proceed(); else this._refuse(ctx, verdict, true);
        return;
      }
      let verdict = null;
      try {
        verdict = inspect(buf);
        if (verdict === null) verdict = this._accountLock(ctx);
      } catch (e) {
        this._internalError(e, 'body');
        if (!this.cfg.failOpen) verdict = { id: 'internal.error', status: 500, strikes: 0, detail: '' };
      }
      if (verdict === ANSWERED) return; // a module already answered the request
      if (verdict !== null && this._decide(ctx, verdict)) return;
      release(this._defuseBody(ctx, buf));
      proceed();
    });
    if (!held) {
      this._warnOnce('stream', 'a request body was already being read when ironwall ran, so it could not be inspected; register ironwall before body parsers (or after them, so that it inspects the parsed body)');
      proceed();
    }
    return undefined;
  }

  /**
   * On a route that feeds a model, strip the characters a reader cannot see from the body
   * before the application gets it. An instruction smuggled in tag characters or bidi
   * controls is then gone by the time the text reaches the model, and the content length
   * the application reads matches what it will receive.
   * @returns {Buffer} the body to release
   */
  _defuseBody(ctx, buf) {
    if (!ctx.isLlm || ctx.llmCfg === null || !ctx.llmCfg.sanitize || buf.length === 0 || buf.length > 4194304) return buf;
    const kind = body.classifyContentType(ctx.req.headers['content-type']);
    if (kind !== 'json' && kind !== 'form' && kind !== 'text') return buf;
    const text = buf.toString('utf8');
    const clean = llm.sanitizeInput(text, { joiners: true });
    if (clean === text) return buf;
    const out = Buffer.from(clean, 'utf8');
    if (ctx.req.headers['content-length'] !== undefined) ctx.req.headers['content-length'] = String(out.length);
    this._report(ctx, { id: 'llm.hidden-characters-removed', status: 0, strikes: 0, detail: (buf.length - out.length) + ' bytes', quiet: true }, false);
    return out;
  }

  /**
   * Inspect a body while the application consumes it: every chunk passes through at once, a copy is
   * kept up to `copyLimit`, and the copy is inspected before the application is told that the body
   * is complete. A parser that waits for the end of the body therefore never acts on a refused one.
   */
  _watch(ctx, copyLimit, sizeLimit, inspect) {
    let size = 0;
    let stopped = false;
    let copy = [];
    const check = (viol) => {
      if (viol === null) return null;
      if (viol === ANSWERED) { stopped = true; return null; } // a module answered the request itself
      const act = this._streamFinding(ctx, viol);
      if (act.stop) stopped = true;
      return act.refuse;
    };
    const tapped = body.tap(ctx.req,
      (chunk) => {
        if (stopped) return null;
        size += chunk.length;
        if (size > sizeLimit) return check({ id: 'body.too-large', status: 413, strikes: 1, detail: '' });
        if (copy !== null) { if (size > copyLimit) copy = null; else copy.push(chunk); }
        return null;
      },
      () => {
        if (stopped || copy === null || size === 0) return null;
        let viol = null;
        try {
          viol = inspect(copy.length === 1 ? copy[0] : Buffer.concat(copy, size));
          if (viol === null) viol = this._accountLock(ctx);
        } catch (e) { this._internalError(e, 'body'); }
        return check(viol);
      },
      (viol) => this._streamRefuse(ctx, viol));
    if (!tapped) this._warnOnce('stream', 'a request body was already being read when ironwall ran, so it could not be inspected; register ironwall before body parsers');
  }

  _multipart(ctx, length, proceed) {
    const req = ctx.req;
    const headers = req.headers;
    const ce = headers['content-encoding'];
    if (ce !== undefined && String(ce).trim().toLowerCase() !== 'identity' && !this.cfg.uploads.allowCompressed) {
      if (this._decide(ctx, { id: 'multipart.compressed', status: 415, strikes: 2, detail: '' })) return undefined;
      return proceed();
    }
    if (length > ctx.uploadLimit && this._decide(ctx, { id: 'body.too-large', status: 413, strikes: 1, detail: '' })) return undefined;
    const m = body.multipartFor(this, ctx, headers);
    if (m.error) {
      if (this._decide(ctx, m.error)) return undefined;
      return proceed();
    }
    const mp = m.mp;
    // Multipart is the one body shape that is scanned part by part as it arrives rather than
    // through inspectBuffer, so the budget is armed around each piece of work: the parts of one
    // upload can be minutes apart, and a single budget covering all of them would mean nothing.
    const budgeted = (fn) => {
      ctx.deadline = performance.now() + this.cfg.limits.inspectMs;
      this.engine.deadline = ctx.deadline;
      this.engine.timedOut = false;
      try {
        const viol = fn();
        if (viol === null && this.engine.timedOut) return { id: 'limit.inspection-budget', status: 413, strikes: 5, detail: '' };
        return viol;
      } finally {
        this.engine.timedOut = false;
        this.engine.deadline = 0;
      }
    };
    if (!ctx.noHold && length !== -1 && length <= ctx.bodyLimit) {
      return this._hold(ctx, ctx.bodyLimit, proceed, (buf) => budgeted(() => mp.write(buf) || mp.end()));
    }
    // A large or chunked upload is validated chunk by chunk while the application consumes it.
    let size = 0;
    let stopped = false;
    const check = (viol) => {
      if (viol === null) return null;
      if (viol === ANSWERED) { stopped = true; return null; } // a module answered the request itself
      const act = this._streamFinding(ctx, viol);
      if (act.stop) stopped = true;
      return act.refuse;
    };
    const tapped = body.tap(req,
      (chunk) => {
        if (stopped) return null;
        size += chunk.length;
        return check(size > ctx.uploadLimit ? { id: 'body.too-large', status: 413, strikes: 1, detail: '' } : budgeted(() => mp.write(chunk)));
      },
      () => (stopped ? null : check(budgeted(() => mp.end()))),
      (viol) => this._streamRefuse(ctx, viol));
    if (!tapped) this._warnOnce('stream', 'a request body was already being read when ironwall ran, so it could not be inspected; register ironwall before body parsers');
    return proceed();
  }

  /**
   * Bodies with a binary or missing content type. The declared type cannot be trusted, so a body
   * small enough to be text is looked at: held when its length is known, otherwise watched as it streams.
   */
  _opaque(ctx, length, proceed) {
    const headers = ctx.req.headers;
    if (length > ctx.uploadLimit && this._decide(ctx, { id: 'body.too-large', status: 413, strikes: 1, detail: '' })) return undefined;
    const inspect = (buf) => {
      const kind = body.sniff(buf);
      return kind === 'binary' ? null : body.inspectBuffer(this, ctx, buf, kind, headers);
    };
    if (!ctx.noHold && length !== -1 && length <= ctx.bodyLimit) return this._hold(ctx, ctx.bodyLimit, proceed, inspect);
    // A declared length above the body limit is an upload: only its size is enforced.
    this._watch(ctx, length === -1 || length <= ctx.bodyLimit ? ctx.bodyLimit : 0, ctx.uploadLimit, inspect);
    return proceed();
  }

  /**
   * What to do with a finding on a body the application is already reading.
   *
   * The same question `_decide` answers, minus the one answer that is no longer available: a
   * challenge cannot be issued once the body is in flight, so a rule in `guard` state refuses
   * like one in `block`. A rule in `learn` or `off` state, or a firewall in monitor mode,
   * records the finding and the body goes on - which is what `rules.modes` and the learning
   * module promise, and what the buffered path has always done.
   *
   * A recorded finding must not end the inspection of the rest of the body: one part of a
   * multipart upload that trips a rule in `learn` state would otherwise hide every part after
   * it. Only a refusal, or a firewall that cannot refuse anything at all, stops the reading.
   * @returns {{refuse: object|null, stop: boolean}}
   */
  _streamFinding(ctx, viol) {
    let state;
    try { state = this.policy.stateFor(viol.id, ctx); } catch (e) { this._internalError(e, 'policy'); return { refuse: viol, stop: true }; }
    if (state === 'off') return { refuse: null, stop: false };
    if (ctx.mode !== 'block') { ctx.state = state; this._report(ctx, viol, true); return { refuse: null, stop: true }; }
    if (state === 'learn') { ctx.state = state; this._report(ctx, viol, false); return { refuse: null, stop: false }; }
    ctx.state = state;
    return { refuse: viol, stop: true };
  }

  /** A violation found while the application is already consuming the stream. */
  _streamRefuse(ctx, viol) {
    this._report(ctx, viol, true);
    const req = ctx.req;
    const res = ctx.res;
    const kill = () => { try { if (!req.destroyed) req.destroy(); } catch (_) { /* already gone */ } };
    if (!res.headersSent && !res.writableEnded) {
      if (typeof res.once === 'function') res.once('finish', kill);
      this._refuse(ctx, viol, true);
    } else {
      ctx.refused = true;
      kill();
    }
  }

  _filesMeta(ctx, req) {
    const files = req.files || (req.file ? [req.file] : null);
    if (!files || typeof files !== 'object') return null;
    const list = Array.isArray(files) ? files : [].concat(...Object.values(files));
    for (const f of list) {
      const name = f && (typeof f.originalname === 'string' ? f.originalname : (typeof f.name === 'string' ? f.name : (typeof f.originalFilename === 'string' ? f.originalFilename : null)));
      if (name !== null && name !== undefined) {
        const r = body.checkFilename(this, ctx, 'file', name);
        if (r !== null) return r;
      }
    }
    return null;
  }

  _noteAccount(ctx, data) {
    if (ctx.account !== '' || data === null || typeof data !== 'object' || Array.isArray(data)) return;
    const fields = this.cfg.authLimit.accountFields;
    for (const k of Object.keys(data)) {
      const val = data[k];
      if (typeof val === 'string' && val.length !== 0 && fields.has(k.toLowerCase())) {
        ctx.account = 'account:' + val.trim().toLowerCase().slice(0, 128);
        return;
      }
    }
  }

  _noteAccountField(ctx, name, value) {
    if (this.cfg.authLimit.accountFields.has(decodeForm(name).toLowerCase())) ctx.account = 'account:' + decodeForm(value).trim().toLowerCase().slice(0, 128);
  }

  /** Too many failed sign-ins for one account, from any number of addresses. */
  _accountLock(ctx) {
    if (!ctx.isAuthRoute || ctx.account === '') return null;
    const al = this.cfg.authLimit;
    if (al.accountMax > 0 && this.accountFails.peek(ctx.account, ctx.now) >= al.accountMax) {
      return { id: 'auth.account-throttled', status: 429, strikes: 0, detail: '', retryAfter: al.windowMs };
    }
    return null;
  }

  /** The language-model settings that apply to a route, resolved once and remembered. */
  _llmSettings(route) {
    const base = this.cfg.llm;
    if (route === null || route.llm === undefined || route.llm === false || route.llm === null) return base;
    if (route._llm !== undefined) return route._llm;
    const merged = Object.assign({}, base, route.llm);
    Object.defineProperty(route, '_llm', { value: merged, enumerable: false });
    return merged;
  }

  /**
   * Score one string on a route that feeds a model. Scores add up across the whole request
   * (a payload split over two fields is still a payload) and, when conversations are
   * tracked, across the turns of one conversation.
   * @returns {object|null} verdict
   */
  _llmValue(ctx, value, where) {
    const cfg = ctx.llmCfg;
    if (cfg === null || typeof value !== 'string' || value.length === 0) return null;
    if (ctx.llmStrings >= cfg.maxStrings) return null;
    ctx.llmStrings++;
    // Scanning is work an attacker can ask for; a request may only ask for so much of it.
    const started = value.length > 4096 ? performance.now() : 0;
    const r = llm.scanInput(value, { maxBytes: cfg.maxScanBytes });
    if (started !== 0) {
      ctx.llmMs = (ctx.llmMs || 0) + (performance.now() - started);
      if (ctx.llmMs > this.cfg.limits.inspectMs) return { id: 'limit.inspection-budget', status: 413, strikes: 2, detail: 'llm scan ' + Math.round(ctx.llmMs) + ' ms' };
    }
    if (r.score === 0) return null;
    if (ctx.llmFindings === null) ctx.llmFindings = new Map();
    for (const f of r.findings) {
      const prev = ctx.llmFindings.get(f.id);
      if (prev === undefined || f.weight > prev.weight) ctx.llmFindings.set(f.id, f);
    }
    // One string blocks on its own score; the request blocks on the sum of its distinct signals.
    let total = 0;
    for (const f of ctx.llmFindings.values()) total += f.weight;
    ctx.llmScore = cfg.aggregate ? total : Math.max(ctx.llmScore, r.score);
    const conv = cfg.conversation;
    if (conv !== null && r.score > 0) {
      const key = this._conversationKey(ctx);
      if (key !== null) {
        const seen = this.conversations.add(key, r.score, ctx.now);
        if (seen.blocked) {
          const v = { id: 'llm.conversation-score', status: 0, strikes: 3, detail: 'conversation score ' + seen.total.toFixed(1) + ' over ' + seen.turns + ' turns' };
          if (conv.action === 'block') return v;
          this._report(ctx, v, false);
        }
      }
    }
    if (ctx.llmScore < cfg.threshold) return null;
    const ids = [...ctx.llmFindings.keys()];
    let top = null;
    for (const f of ctx.llmFindings.values()) if (top === null || f.weight > top.weight) top = f;
    const verdict = { id: top.id, status: 0, strikes: 2, detail: 'score ' + ctx.llmScore + ' in ' + (where || 'body') + ': ' + ids.join(',') };
    if (cfg.action === 'block') return verdict;
    this._report(ctx, verdict, false);
    ctx.llmFindings.clear();
    ctx.llmScore = 0;
    return null;
  }

  /** The identifier that ties several requests into one conversation, if the client sends one. */
  _conversationKey(ctx) {
    const conv = ctx.llmCfg === null ? null : ctx.llmCfg.conversation;
    if (conv === null) return null;
    if (ctx.conversationId !== undefined && ctx.conversationId !== null) return ctx.conversationId;
    let id = null;
    const h = ctx.req && ctx.req.headers ? ctx.req.headers[conv.header] : undefined;
    if (typeof h === 'string' && h.length !== 0 && h.length <= 200) id = 'c:' + h;
    else if (ctx.ipKey !== 'unknown' && ctx.ipKey !== '') id = 'ip:' + ctx.ipKey;
    ctx.conversationId = id;
    return id;
  }

  /** Every string of a parsed body, on a route that feeds a model. */
  _llmInspect(ctx, data) {
    const cfg = ctx.llmCfg;
    if (cfg === null) return null;
    const fields = cfg.fields;
    const stack = [data];
    const keys = [''];
    while (stack.length > 0 && ctx.llmStrings < cfg.maxStrings) {
      const val = stack.pop();
      const key = keys.pop();
      if (typeof val === 'string') {
        if (fields !== null && !fields.has(key)) continue;
        if (cfg.conversation !== null && cfg.conversation.field !== null && key === cfg.conversation.field && val.length <= 200) {
          ctx.conversationId = 'c:' + val;
          continue;
        }
        const v = this._llmValue(ctx, val, 'body.' + (key || 'value'));
        if (v !== null) return v;
      } else if (Array.isArray(val)) {
        for (let i = val.length - 1; i >= 0; i--) { stack.push(val[i]); keys.push(key); }
      } else if (val !== null && typeof val === 'object') {
        for (const k of Object.keys(val)) { stack.push(val[k]); keys.push(k.toLowerCase()); }
      }
    }
    return null;
  }

  /** A prompt larger than the budget is refused before it reaches the model. */
  _llmTokenLimit(ctx, text) {
    const cfg = ctx.llmCfg;
    if (cfg === null || cfg.maxInputTokens <= 0 || typeof text !== 'string' || text.length === 0) return null;
    // Four characters per token is the floor for any tokenizer; skip the estimate when the
    // text is far too short to reach the limit.
    if (text.length < cfg.maxInputTokens * 2) return null;
    const tokens = llm.estimateTokens(text);
    if (tokens <= cfg.maxInputTokens) return null;
    return { id: 'llm.input-too-large', status: 413, strikes: 1, detail: tokens + ' tokens over ' + cfg.maxInputTokens };
  }

  // -----------------------------------------------------------------------------------------
  // WebSocket and other message transports
  // -----------------------------------------------------------------------------------------

  _wsHandshake(ctx) {
    const cfg = this.cfg.websocket;
    if (cfg === null) return null;
    const origin = ctx.req.headers.origin;
    if (origin === undefined) {
      if (cfg.requireOrigin) return { id: 'ws.origin-missing', status: 403, strikes: 1, detail: '' };
    } else if (typeof origin !== 'string' || origin === 'null' || !originAllowed(origin, ctx, this._wsOrigins)) {
      // The handshake carries the user's cookies; a page on another site must not be able to open the socket.
      return { id: 'ws.cross-site-origin', status: 403, strikes: 0, detail: logSafe(String(origin), 100) };
    }
    if (ctx.limited && cfg.maxConnectionsPerIp > 0 && this.wsConnections.get(ctx.ipKey) >= cfg.maxConnectionsPerIp) {
      return { id: 'ws.too-many-connections', status: 429, strikes: 1, detail: '' };
    }
    return null;
  }

  /**
   * Register a live connection (WebSocket, Socket.IO socket...). `close(code, reason)` must close it.
   * @returns {object} connection record to pass to wsMessage() and wsClose()
   */
  wsOpen(req, close, settings) {
    let base = req && req[CTX];
    if (!base) {
      // The handshake did not pass through upgrade(); build what is needed from the request.
      base = this._context(req || { headers: {}, socket: null, url: '/' }, null);
      base.pathDecoded = ((req && req.url) || '/').split('?')[0];
      base.pathLower = base.pathDecoded.toLowerCase();
    }
    const conn = { base, ipKey: base.ipKey, close, open: true, settings: settings || null };
    this.wsConnections.inc(conn.ipKey);
    let set = this._sockets.get(conn.ipKey);
    if (set === undefined) { set = new Set(); this._sockets.set(conn.ipKey, set); }
    set.add(conn);
    return conn;
  }

  wsClose(conn) {
    if (!conn.open) return;
    conn.open = false;
    this.wsConnections.dec(conn.ipKey);
    const set = this._sockets.get(conn.ipKey);
    if (set !== undefined) { set.delete(conn); if (set.size === 0) this._sockets.delete(conn.ipKey); }
  }

  /**
   * Inspect one inbound message. `data` is a string, a Buffer, or an already-decoded value (event arguments).
   * @returns {{code: number, reason: string, verdict: object}|null} non-null when the connection must be closed
   */
  wsMessage(conn, data, isBinary, settings) {
    // A per-server override (wall.ws(wss, opts)) may only tighten what the configuration allows.
    const base0 = this.cfg.websocket;
    const over = settings || conn.settings;
    const cfg = base0 === null ? null : (over ? tightenWs(base0, over) : base0);
    if (cfg === null || this.cfg.mode === 'off') return null;
    const base = conn.base;
    if (base.skipped || base.allowlisted) return null;
    if (conn.refused !== undefined) return conn.refused; // already being closed: drop whatever was still in flight
    this.counters.websocketMessages++;
    const now = Date.now();
    const ctx = this._miniContext(base);
    ctx.conn = conn;
    conn.last = ctx;
    let verdict = null;
    let code = 1008;
    try {
      if (this.reputation !== null && this.reputation.bannedUntil(conn.ipKey, now) !== 0) {
        verdict = { id: 'ip.banned', status: 403, strikes: 0, detail: '', quiet: true };
      } else if (conn.base.limited && !this.wsMessages.hit(conn.ipKey, cfg.messages, now).allowed) {
        verdict = { id: 'ws.rate-limit', status: 429, strikes: 1, detail: '' };
      } else {
        const isBuf = Buffer.isBuffer(data);
        // Socket.IO hands over decoded event arguments, not a frame: measure what they weigh.
        const size = isBuf ? data.length : (typeof data === 'string' ? Buffer.byteLength(data) : messageSize(data, cfg.maxMessageBytes));
        if (size > cfg.maxMessageBytes) { verdict = { id: 'ws.message-too-large', status: 413, strikes: 1, detail: '' }; code = 1009; }
        else if (cfg.inspect) verdict = this._wsInspect(ctx, data, isBuf, isBinary === true);
      }
    } catch (e) {
      this._internalError(e, 'websocket');
      if (!this.cfg.failOpen) verdict = { id: 'internal.error', status: 500, strikes: 0, detail: '' };
    }
    if (verdict === null) return null;
    this._report(ctx, verdict, true);
    if (ctx.mode !== 'block') return null;
    conn.refused = { code, reason: 'policy violation', verdict };
    return conn.refused;
  }

  _wsInspect(ctx, data, isBuf, isBinary) {
    this.engine.deadline = ctx.deadline;
    this.engine.timedOut = false;
    let r = null;
    if (typeof data === 'string' || isBuf) {
      let text;
      if (isBuf) {
        if (isBinary && (data.length > 65536 || body.sniff(data) === 'binary')) { this.engine.deadline = 0; return null; }
        text = data.toString('utf8');
      } else text = data;
      // JSON, bare or behind a framing prefix such as Socket.IO's "42[...]" or "42/chat,7[...]".
      let start = 0;
      const first = text.charCodeAt(0);
      if (first !== 123 && first !== 91) {
        const m = /^\d{1,3}(?:\/[^,]{1,100},)?\d{0,12}(?=[\[{])/.exec(text);
        start = m !== null ? m[0].length : -1;
      }
      let parsed;
      let ok = false;
      if (start !== -1) { try { parsed = JSON.parse(start === 0 ? text : text.slice(start)); ok = true; } catch (_) { ok = false; } }
      if (ok && start > 0 && text.length <= 4096) r = this._scan(ctx, text.slice(0, start), LOC.BODY, false, 'frame');
      if (r === null && ctx.isLlm && ctx.llmCfg !== null && ctx.llmCfg.scanWebsocket) {
        r = ok ? this._llmInspect(ctx, parsed) : this._llmValue(ctx, text, 'websocket');
      }
      if (r === null) r = ok ? body.inspectValue(this, ctx, parsed) : this._scan(ctx, text, LOC.BODY, false, 'message');
    } else {
      if (ctx.isLlm && ctx.llmCfg !== null && ctx.llmCfg.scanWebsocket) r = this._llmInspect(ctx, data);
      if (r === null) r = body.inspectValue(this, ctx, data);
    }
    this.engine.deadline = 0;
    if (r === null && this.engine.timedOut) { this.engine.timedOut = false; return { id: 'limit.inspection-budget', status: 413, strikes: 5, detail: '' }; }
    return r;
  }

  // -----------------------------------------------------------------------------------------
  // Decisions, reporting, reputation
  // -----------------------------------------------------------------------------------------

  /**
   * Act on a finding according to the state its rule is in.
   * @returns {boolean} true when the request has been answered
   */
  _decide(ctx, verdict) {
    const state = this.policy.stateFor(verdict.id, ctx);
    if (state === 'off') return false;
    ctx.state = state;
    if (ctx.mode !== 'block' || state === 'learn') {
      this._report(ctx, verdict, false);
      return false;
    }
    if (state === 'guard') {
      this._report(ctx, verdict, false);
      return this.challenge.handle(ctx, verdict);
    }
    this._report(ctx, verdict, true);
    this._refuse(ctx, verdict, true);
    return true;
  }

  /**
   * Findings that did not decide anything alone have added up. Risk never refuses outright
   * what a real client could have sent: it guards, unless the route's tier says the total
   * is beyond doubt.
   * @returns {boolean} true when the request has been answered
   */
  _decideRisk(ctx) {
    const action = this.policy.riskAction(ctx);
    if (action === 'allow') return false;
    const top = ctx.signals.reduce((a, b) => (b.weight > a.weight ? b : a));
    const verdict = { id: 'risk.' + action, status: action === 'block' ? 0 : 429, strikes: action === 'block' ? 2 : 0, detail: 'risk ' + ctx.risk + ', led by ' + top.rule };
    ctx.risk = 0; // decided once per request
    return this._decide(ctx, verdict);
  }

  /** Write the refusal for a verdict. Reports it first unless that already happened. */
  _refuse(ctx, verdict, reported) {
    if (ctx.refused) return;
    if (!reported && verdict.reported !== true) this._report(ctx, verdict, true);
    ctx.refused = true;
    if (ctx.onRefuse !== null) { try { ctx.onRefuse(verdict); } catch (e) { this._internalError(e, 'onRefuse'); } }
    if (ctx.res !== null) sendBlock(this, ctx, verdict);
  }

  /**
   * Report a finding that was recognised after the fact, in a module's `done` or `event` hook,
   * when the request it belongs to has already been answered. It is logged, reaches every
   * listener and counts like any other finding, but it decides nothing.
   * @param {object} ctx the request context the module was given
   * @param {{id: string, detail?: string, status?: number, uniform?: boolean}} finding
   */
  report(ctx, finding) {
    if (ctx === null || ctx === undefined || finding === null || typeof finding !== 'object' || typeof finding.id !== 'string') return;
    const state = this.policy.stateFor(finding.id, ctx);
    if (state === 'off') return;
    ctx.state = state === 'block' ? 'learn' : state; // nothing can be refused any more
    this._report(ctx, { id: finding.id, status: finding.status || 0, strikes: 0, detail: finding.detail || '', uniform: finding.uniform === true }, false);
  }

  _incident(ctx) {
    if (ctx.incident === '') ctx.incident = crypto.randomBytes(6).toString('hex');
    return ctx.incident;
  }

  _report(ctx, verdict, decisive) {
    const blocking = decisive && ctx.mode === 'block';
    const state = ctx.state === null ? 'block' : ctx.state;
    const c = this.counters;
    if (verdict.id === 'ip.banned' || verdict.id === 'ip.blocklisted') c.bannedHits++;
    else if (verdict.status === 429) c.rateLimited++;
    if (blocking) c.blocked++; else if (state === 'guard' && ctx.mode === 'block') c.guarded++; else c.monitored++;
    this._incident(ctx);
    verdict.reported = true;
    // Only a rule that is sure enough to block is sure enough to count towards a ban.
    if (blocking && verdict.strikes > 0) this._strike(ctx, verdict.strikes, verdict.id);
    if (verdict.quiet === true) return;
    const req = ctx.req;
    const event = {
      id: ctx.incident,
      time: new Date().toISOString(),
      action: blocking ? 'block' : (state === 'guard' && ctx.mode === 'block' ? 'guard' : 'monitor'),
      reason: verdict.id,
      state,
      tier: ctx.tier,
      risk: ctx.risk,
      signals: ctx.signals === null ? [] : ctx.signals.map((s) => ({ rule: s.rule, weight: s.weight })),
      status: verdict.status || this.cfg.response.status,
      // A detail can be attacker text (a denied JSON key, a multipart part-header value), and it
      // travels to logs and listeners exactly like the other fields here - so what a credential
      // field brought in is taken out of it first.
      detail: logSafe(this._redactSecrets(ctx, verdict.detail || ''), 200),
      ip: ctx.ip,
      method: req ? (ctx.upgrade ? 'WEBSOCKET' : req.method) : '',
      host: ctx.host,
      url: req ? logSafe(this.fields === null ? (req.url || '') : this.fields.redactUrl(req.url || ''), 300) : '',
      userAgent: req && req.headers ? logSafe(req.headers['user-agent'] || '', 200) : '',
      score: ctx.total,
      matches: this.fields === null || ctx.matches === null || ctx.matches === undefined
        ? (ctx.matches || [])
        : ctx.matches.map((m) => (typeof m.match === 'string' ? Object.assign({}, m, { match: this.fields.redactValue(m.match) }) : m))
    };
    this.emit(event.action, event);
    this._log(event);
    if (this.cfg.onBlock !== null) { try { this.cfg.onBlock(event, req); } catch (e) { this._internalError(e, 'onBlock'); } }
    if (this.modules.hasEvent) this.modules.event(event, ctx);
  }

  /**
   * Does this Origin or Referer name the site that is answering? A browser sends one on every
   * same-site form post, so taking it as a destination the request chose would put the
   * application's calls to its own API under the forgery guard - and refuse them wherever the
   * site's own name resolves to an internal address. A foreign one stays evidence.
   */
  _namesThisSite(ctx, value) {
    const at = value.indexOf('://');
    if (at === -1 || at > 16) return false;
    let host = value.slice(at + 3);
    const end = host.search(/[/?#]/);
    if (end !== -1) host = host.slice(0, end);
    if (host.charCodeAt(0) === 91) { const b = host.indexOf(']'); if (b !== -1) host = host.slice(0, b + 1); }
    else { const c = host.lastIndexOf(':'); if (c !== -1) host = host.slice(0, c); }
    host = host.toLowerCase();
    if (host.length === 0) return false;
    return host === ctx.host || (this.cfg.allowedHosts !== null && this.cfg.allowedHosts(host));
  }

  /**
   * The values of credential fields, out of a line that is about to be logged.
   *
   * The runtime guards compare every request value against the operation they sit on, and report
   * what matched. For a password that reaches a shell or a file path, "what matched" is the
   * password, and this package promises one is never logged. Only fields the `real` module
   * classified as credentials are in the set, there are at most sixteen of them, and the work is
   * one search each over a line of at most 200 characters.
   */
  _redactSecrets(ctx, detail) {
    const secrets = ctx === null || ctx === undefined ? null : ctx.secretValues;
    if (secrets === null || secrets === undefined || typeof detail !== 'string' || detail.length === 0) return detail;
    let out = detail;
    for (const value of secrets) {
      if (value.length >= 4 && out.indexOf(value) !== -1) out = out.split(value).join('[redacted]');
    }
    return out;
  }

  /**
   * Tell the operator, once per kind, how requests reach this server when trustProxy does not say it.
   * Nothing here changes how a request is treated.
   */
  _proxyHint(ctx, headers) {
    const client = ctx.client;
    if (ctx.ipObj === null || client === null || !headers) return;
    if (client.via === 'cloudflare') {
      if (client.viaProxy) this._warnOnce('proxy-auto', 'requests arrive through Cloudflare; client addresses are read from CF-Connecting-IP. Set trustProxy: "cloudflare" to say so explicitly, and requireProxy: true to refuse requests that bypass Cloudflare.');
      else this._warnOnce('proxy-cf', 'a request came from a Cloudflare address without a usable CF-Connecting-IP header; it is not counted against any client');
      return;
    }
    if (client.via === 'local') {
      if (!client.viaProxy) {
        // A peer on our own network that forwards nothing: an internal client, a health check,
        // or a proxy that was never told to pass the address on. Nothing to say about the first two.
        if (headers['x-forwarded-for'] === undefined && headers['x-real-ip'] === undefined) return;
        this._warnOnce('proxy-local-unusable', 'requests arrive from ' + ctx.ip + ' with a forwarding header that holds no usable address, so every visitor behind it counts as that one address and rate limits and bans are off for them. Set trustProxy to the proxy\'s address range once its header is right.');
        return;
      }
      if (client.hops > 1) {
        this._warnOnce('proxy-chain', 'requests reach this server through more than one proxy. The address closest to this server (' + ctx.ip + ') is the one counted, which is the edge rather than the visitor if a CDN is in front: set trustProxy to that CDN\'s address ranges so its visitors are told apart.');
      } else {
        this._warnOnce('proxy-local', 'requests arrive through a proxy at ' + (client.peer === null ? 'this network' : client.peer.s) + ', so visitors are identified by the address it forwards (' + ctx.ip + ') and are limited and banned one by one. Set trustProxy to that proxy\'s address range to say so explicitly, or trustProxy: false if nothing in front of this server sets the header.');
      }
      return;
    }
    if (client.viaProxy) return;
    if (headers['x-forwarded-for'] === undefined && headers['x-real-ip'] === undefined && headers.forwarded === undefined && headers['cf-connecting-ip'] === undefined && headers['true-client-ip'] === undefined && headers['fastly-client-ip'] === undefined) return;
    if (!ctx.limited) {
      this._warnOnce('proxy', 'requests arrive through a proxy at ' + ctx.ip + ', but trustProxy does not name it. All clients therefore share one address, and rate limits and bans per address are switched off for them. Set trustProxy (for example "loopback", "private" or the proxy\'s address range) to limit and ban real clients.');
    } else {
      this._warnOnce('proxy-public', 'a request from ' + ctx.ip + ' carried a forwarding header, which was not believed because trustProxy does not name that address. If ' + ctx.ip + ' is your own CDN or load balancer, set trustProxy to its address ranges: until then all its visitors share one rate limit and one ban. If it is not yours, nothing needs doing.');
    }
  }

  _strike(ctx, points, reason) {
    if (this.reputation === null || ctx.ipObj === null || ctx.allowlisted || !ctx.limited) return;
    const r = this.reputation.strike(ctx.ipKey, points, reason, Date.now());
    if (r.banned) this._announceBan(ctx.ipKey, r.until, reason, r.offences);
  }

  _announceBan(key, until, reason, offences) {
    this.counters.bans++;
    const event = { key, until: new Date(until).toISOString(), untilMs: until, reason, offences };
    this.emit('ban', event);
    this._log({ action: 'ban', key, until: event.until, reason, offences });
    // Connections the source already has open are closed as well.
    const set = this._sockets.get(key);
    if (set !== undefined) {
      for (const conn of Array.from(set)) { try { conn.close(1008, 'policy violation'); } catch (_) { /* already closed */ } }
    }
  }

  /** Called from the response hook with the final status code. */
  _trackStatus(ctx, status) {
    if (ctx.allowlisted || ctx.refused || ctx.skipped || ctx.mode !== 'block' || ctx.ipObj === null) return;
    const cfg = this.cfg;
    const now = Date.now();
    if (ctx.isAuthRoute && cfg.authLimit.failureStatuses.has(status)) {
      if (ctx.account !== '') this.accountFails.add(ctx.account, now);
      if (!ctx.limited) return;
      const n = this.authFails.add(ctx.ipKey, now);
      if (n > cfg.authLimit.max) this._strike(ctx, 3, 'auth.brute-force');
      return;
    }
    if (cfg.probeLimit === null || !ctx.limited) return;
    if (status === 404) {
      if (this.notFound.add(ctx.ipKey, now) > cfg.probeLimit.notFound) {
        this.notFound.reset(ctx.ipKey);
        this._strike(ctx, cfg.probeLimit.strikes, 'probe.not-found-flood');
      }
    } else if (status === 401 || status === 403) {
      if (this.denied.add(ctx.ipKey, now) > cfg.probeLimit.denied) {
        this.denied.reset(ctx.ipKey);
        this._strike(ctx, cfg.probeLimit.strikes, 'probe.denied-flood');
      }
    }
  }

  /**
   * Detect properties that appeared on Object.prototype while the process was serving requests.
   * In block mode they are removed again, which undoes the pollution for every later request.
   */
  _checkPrototype(ctx) {
    let polluted = null;
    // eslint-disable-next-line guard-for-in
    for (const k in PROBE) {
      if (this._protoBaseline.has(k)) continue;
      if (polluted === null) polluted = [];
      polluted.push(k);
    }
    if (polluted === null) return;
    if (ctx.mode === 'block') {
      for (const k of polluted) { try { delete Object.prototype[k]; } catch (_) { /* not configurable */ } }
    } else {
      for (const k of polluted) this._protoBaseline.add(k); // report once, leave it in place
    }
    // The request being answered is not necessarily the one that caused it, so nobody is struck.
    this._report(ctx, { id: 'proto.runtime-pollution', status: 0, strikes: 0, detail: polluted.map((k) => logSafe(k, 40)).join(',') }, false);
  }

  /**
   * Called by a runtime guard that found request input changing the meaning of an operation
   * (a query, a command, a path, an outbound call).
   * @returns {boolean} true when the operation must be stopped
   */
  _sinkViolation(id, detail, strikes, context) {
    const ctx = context || this.als.getStore();
    if (!ctx || ctx.skipped || ctx.allowlisted) return false;
    const verdict = { id, status: 0, strikes: strikes === undefined ? 5 : strikes, detail: logSafe(detail || '', 160) };
    this._report(ctx, verdict, true);
    if (ctx.mode !== 'block') return false;
    if (ctx.forced === null) {
      ctx.forced = verdict;
      // The refusal is normally written when the application answers: whatever it sends is replaced.
      // An application that catches the error and never answers would leave the client waiting, so
      // the refusal goes out on the next turn of the event loop if nothing has been sent by then.
      if (ctx.res !== null) {
        const pending = setImmediate(() => { if (!ctx.refused) { try { this._refuse(ctx, verdict); } catch (e) { this._internalError(e, 'refuse'); } } });
        if (typeof pending.unref === 'function') pending.unref();
      }
    }
    if (ctx.conn) { try { ctx.conn.close(1008, 'policy violation'); } catch (_) { /* already closed */ } }
    return true;
  }

  /**
   * safePath() refused a path. When the request it came from is known and the path was an attempt to
   * leave the directory, the attempt is reported and the request is refused like any other attack.
   */
  _helperRefused(e) {
    if (e === null || typeof e !== 'object' || e.code !== 'IRONWALL_BLOCKED') return;
    const strikes = HOSTILE_PATH.get(e.reason);
    if (strikes === undefined) return; // an unusable name rather than an attack: the application's to answer
    const ctx = this.als.getStore();
    if (!ctx || ctx.res === null) return;
    try { this._sinkViolation(e.reason, 'safePath() refused a path from the request', strikes, ctx); } catch (err) { this._internalError(err, 'safePath'); }
  }

  /** Report something that is not tied to one request (for example an outbound connection made by a dependency). */
  _processEvent(reason, detail, blocked) {
    if (blocked) this.counters.blocked++; else this.counters.monitored++;
    const event = { id: crypto.randomBytes(6).toString('hex'), time: new Date().toISOString(), action: blocked ? 'block' : 'monitor', reason, status: 0, detail: logSafe(detail || '', 200), ip: '', method: '', host: '', url: '', userAgent: '', score: 0, matches: [] };
    this.emit(event.action, event);
    this._log(event);
    if (this.cfg.onBlock !== null) { try { this.cfg.onBlock(event, null); } catch (e) { this._internalError(e, 'onBlock'); } }
  }

  /** The context of the request (or message) being handled right now, for the runtime guards. */
  _current() {
    const ctx = this.als.getStore();
    return ctx && !ctx.skipped && !ctx.allowlisted ? ctx : null;
  }

  /** Run `fn` without the runtime guards, for code that builds dynamic queries or commands on purpose. */
  unguarded(fn) { return this.als.exit(fn); }

  /** Make listeners on the request run with the request as current context, however the event was triggered. */
  _bindEmitter(req, ctx) {
    const als = this.als;
    const emit = req.emit;
    // Bound to a name first: see the note in installResponseHooks().
    const guard = this;
    const bound = function ironwallEmit() {
      const args = arguments;
      try {
        return als.run(ctx, () => emit.apply(req, args));
      } catch (e) {
        // A listener ('data', 'end') ran a guarded synchronous operation and did not catch the refusal.
        if (guard._absorb(e, ctx)) return true;
        throw e;
      }
    };
    req.emit = bound;
  }

  // -----------------------------------------------------------------------------------------
  // Operator API
  // -----------------------------------------------------------------------------------------

  _key(ipOrReq) {
    if (ipOrReq && typeof ipOrReq === 'object') {
      if (ipOrReq[CTX]) return ipOrReq[CTX].ipKey;
      if (ipOrReq.raw && ipOrReq.raw[CTX]) return ipOrReq.raw[CTX].ipKey;
      if (ipOrReq.req && ipOrReq.req[CTX]) return ipOrReq.req[CTX].ipKey;
      if (ipOrReq.socket || ipOrReq.connection) return rateKey(protocol.resolveClient(ipOrReq, this.cfg).ip);
    }
    const s = String(ipOrReq);
    if (s.endsWith('::/64')) return s;
    const p = parseIp(s);
    if (p === null) throw new TypeError('ironwall: not an IP address: ' + logSafe(s, 60));
    return rateKey(p);
  }

  /** Ban an address (for IPv6, its /64 network). `duration` accepts milliseconds or "10m", "1h", "7d". */
  ban(ip, duration, reason) {
    if (this.reputation === null) throw new Error('ironwall: banning is disabled (ban: false)');
    const ms = parseDuration(duration, this.cfg.ban.durationsMs[0]);
    const key = this._key(ip);
    const until = this.reputation.ban(key, ms, reason || 'manual', Date.now());
    this._announceBan(key, until, reason || 'manual', 0);
    return until;
  }

  unban(ip) {
    if (this.reputation === null) return false;
    const key = this._key(ip);
    const was = this.reputation.unban(key);
    if (was) this.emit('unban', { key });
    return was;
  }

  isBanned(ip) { return this.reputation !== null && this.reputation.bannedUntil(this._key(ip), Date.now()) !== 0; }

  /** @returns {Array<{key: string, until: number, reason: string, offences: number}>} */
  bans() { return this.reputation === null ? [] : this.reputation.list(Date.now()); }

  /** Add strike points for a request or address from application code. */
  strike(ipOrReq, points, reason) {
    if (this.reputation === null) return;
    const key = this._key(ipOrReq);
    const r = this.reputation.strike(key, points === undefined ? 1 : points, reason || 'application', Date.now());
    if (r.banned) this._announceBan(key, r.until, reason || 'application', r.offences);
  }

  /** Tell the guard that a sign-in attempt failed, for applications that do not answer with 401 or 403. */
  recordAuthFailure(req, account) {
    if (this.authFails === null) return;
    const ctx = req && (req[CTX] || (req.raw && req.raw[CTX]) || (req.req && req.req[CTX]));
    const key = ctx ? ctx.ipKey : this._key(req);
    const now = Date.now();
    const acct = account ? 'account:' + String(account).trim().toLowerCase().slice(0, 128) : (ctx ? ctx.account : '');
    if (acct) this.accountFails.add(acct, now);
    if (ctx && !ctx.limited) return; // the address is a proxy or an internal service: only the account is counted
    const n = this.authFails.add(key, now);
    if (ctx && n > this.cfg.authLimit.max) this._strike(ctx, 3, 'auth.brute-force');
  }

  /** A cost-weighted budget, for example model tokens per user per day. */
  budget(name, opts) {
    if (this._budgets.has(name)) return this._budgets.get(name);
    const windowMs = parseDuration(opts && opts.window, 60000);
    const limit = opts && opts.limit;
    if (!(limit > 0)) throw new TypeError('ironwall: a budget needs a positive limit');
    const counter = new WindowCounter(windowMs, (opts && opts.maxKeys) || 100000);
    const b = {
      /** @returns {{allowed: boolean, count: number, remaining: number, resetMs: number}} */
      consume: (key, cost) => counter.hit(String(key), limit, Date.now(), cost === undefined ? 1 : cost),
      peek: (key) => counter.peek(String(key), Date.now()),
      reset: (key) => counter.reset(String(key)),
      _counter: counter
    };
    this._budgets.set(name, b);
    return b;
  }

  /**
   * A budget measured in money or in tokens, for example model spend per user per day.
   * @param {string} name
   * @param {{limit: number, window?: string|number, by?: 'usd'|'tokens', maxKeys?: number}} opts
   */
  costBudget(name, opts) {
    const existing = this._costBudgets.get(name);
    if (existing !== undefined) return existing;
    const b = new llm.CostBudget(opts);
    this._costBudgets.set(name, b);
    return b;
  }

  stats() {
    return Object.assign({}, this.counters, {
      trackedSources: this.reputation === null ? 0 : this.reputation.size,
      activeBans: this.reputation === null ? 0 : this.reputation.list(Date.now()).length,
      openSockets: this._sockets.size,
      rules: this.engine.rules.length,
      mode: this.cfg.mode,
      sensitivity: this.cfg.sensitivity
    });
  }

  /** The rule catalogue that is loaded. */
  rules() { return this.engine.describe(); }

  /** The request being handled in the current async context (available once a runtime guard is installed). */
  currentRequest() { const ctx = this.als.getStore(); return ctx ? ctx.req : undefined; }

  /** What ironwall knows about a request it has inspected. */
  info(req) {
    const ctx = req && (req[CTX] || (req.raw && req.raw[CTX]) || (req.req && req.req[CTX]));
    if (!ctx) return null;
    return { ip: ctx.ip, viaProxy: ctx.client ? ctx.client.viaProxy : false, secure: ctx.secure, host: ctx.host, score: ctx.total, mode: ctx.mode, incident: ctx.incident || null };
  }

  /** Stop background timers. Call when shutting down. */
  close() { clearInterval(this._sweeper); this.modules.close(); files.unbind(this.cfg.limits); GUARDS.delete(this); }

  // -----------------------------------------------------------------------------------------
  // Internals
  // -----------------------------------------------------------------------------------------

  _sweep() {
    const now = Date.now();
    for (const c of [this.limiter, this.authFails, this.authTries, this.accountFails, this.notFound, this.denied, this.wsMessages, this.aiCrawlerLimiter].concat(this.routeLimiters)) if (c) c.sweep(now);
    for (const b of this._budgets.values()) b._counter.sweep(now);
    for (const b of this._costBudgets.values()) b.sweep(now);
    if (this.reputation !== null) this.reputation.sweep(now);
    if (this.conversations !== null) this.conversations.sweep(now);
    this.challenge.sweep(now);
    this.modules.sweep(now);
  }

  _fault(e, ctx, req, res, next) {
    this._internalError(e, 'handle');
    // A check that failed is no reason to turn a visitor away, except where a miss costs money.
    if (this.cfg.failOpen && !(ctx !== null && ctx.tier === 'critical' && this.cfg.failOpen !== 'always')) return next();
    try {
      if (!res.headersSent) { res.statusCode = 500; res.setHeader('Content-Type', 'text/plain; charset=utf-8'); res.end('Internal Server Error\n'); }
    } catch (_) { /* nothing left to do */ }
    return undefined;
  }

  _internalError(e, where) {
    this.counters.faults++;
    this.emit('fault', { where, error: e });
    this._warnOnce('fault:' + where + ':' + String(e && e.message), 'internal error in ' + where + ': ' + ((e && e.stack) || String(e)));
  }

  _warnOnce(key, message) {
    if (this._warned.has(key) || this._warned.size > 200) return;
    this._warned.add(key);
    this.emit('warning', { key, message });
    if (this.cfg.log === 'default') console.warn('[ironwall] ' + message);
    else if (typeof this.cfg.log === 'function') { try { this.cfg.log({ action: 'warning', message }); } catch (_) { /* logger failed */ } }
  }

  _log(event) {
    const log = this.cfg.log;
    if (log === false) return;
    if (typeof log === 'function') { try { log(event); } catch (_) { /* logger failed */ } return; }
    // Default logger: one JSON line per event, at most 20 lines per second so that an attack cannot flood the log.
    const sec = Math.floor(Date.now() / 1000);
    if (sec !== this._logWindow) {
      if (this._logDropped > 0) console.warn('[ironwall] ' + this._logDropped + ' further events not logged');
      this._logWindow = sec; this._logCount = 0; this._logDropped = 0;
    }
    if (++this._logCount > 20) { this._logDropped++; return; }
    console.warn('[ironwall] ' + JSON.stringify(event));
  }
}

Guard.SEEN = SEEN;
Guard.CTX = CTX;

/**
 * The guard and request context that are current in this async context, whichever instance they belong to.
 * The runtime guards patch process-wide modules, so they cannot be tied to one instance.
 * @returns {{guard: Guard, ctx: object}|null}
 */
function activeContext() {
  for (const g of GUARDS) {
    const ctx = g._current();
    if (ctx !== null) return { guard: g, ctx };
  }
  return null;
}

module.exports = { Guard, IronwallError, activeContext, decodeForm, socketResponse, CTX, SEEN };
