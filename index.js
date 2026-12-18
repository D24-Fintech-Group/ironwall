'use strict';

/**
 * ironwall - request firewall and runtime guards for Node.js servers.
 *
 *   const ironwall = require('ironwall');
 *   const wall = ironwall();        // strict defaults
 *   app.use(wall);                  // Express, Connect and anything with (req, res, next)
 *   wall.attach(server);            // any framework: protect the server itself
 */

const { Guard, IronwallError, CTX } = require('./lib/guard');
const server = require('./lib/server');
const { Engine } = require('./lib/engine');
const llm = require('./lib/llm');
const ip = require('./lib/ip');

function lazy(path) {
  let mod = null;
  return () => (mod === null ? (mod = require(path)) : mod);
}
const adapters = {
  fastify: lazy('./lib/adapters/fastify'),
  koa: lazy('./lib/adapters/koa'),
  web: lazy('./lib/adapters/web'),
  ws: lazy('./lib/adapters/ws'),
  socketio: lazy('./lib/adapters/socketio')
};
const rasp = {
  sql: lazy('./lib/rasp/sql'),
  shell: lazy('./lib/rasp/shell'),
  path: lazy('./lib/rasp/path'),
  outbound: lazy('./lib/rasp/outbound'),
  nosql: lazy('./lib/rasp/nosql')
};
const csrf = lazy('./lib/csrf');
const tls = lazy('./lib/tls');
const safe = lazy('./lib/safe');

/**
 * Create a firewall. The returned value is an Express/Connect middleware and also carries
 * every other integration and control as a method.
 * @param {object} [options]
 */
function ironwall(options) {
  const guard = new Guard(options);
  const wall = function ironwallMiddleware(req, res, next) { return guard.handle(req, res, next); };

  wall.guard = guard;

  // ---- integrations --------------------------------------------------------------------------
  wall.middleware = () => wall;
  wall.express = () => wall;
  wall.attach = (srv) => server.attach(guard, srv);
  wall.wrap = (listener) => server.wrap(guard, listener);
  let fastifyPlugin = null;
  Object.defineProperty(wall, 'fastify', { enumerable: true, get: () => (fastifyPlugin === null ? (fastifyPlugin = adapters.fastify().create(guard)) : fastifyPlugin) });
  wall.koa = () => adapters.koa().middleware(guard);
  wall.fetchHandler = (handler, opts) => adapters.web().wrap(guard, handler, opts);
  wall.ws = (wss, opts) => adapters.ws().protect(guard, wss, opts);
  wall.socketio = (io, opts) => adapters.socketio().protect(guard, io, opts);

  // ---- runtime guards --------------------------------------------------------------------------
  wall.protectDb = (client, opts) => rasp.sql().protectDb(guard, client, opts);
  wall.checkSql = (sql, opts) => rasp.sql().checkCurrent(guard, sql, opts);
  wall.protectShell = (opts) => rasp.shell().protectShell(guard, opts);
  wall.protectFs = (opts) => rasp.path().protectFs(guard, opts);
  wall.safePath = (base, userPath, opts) => {
    // From here on requests carry their context, so that a refused path can be tied to its request.
    if (!guard.raspActive) guard._enableRasp();
    try {
      return rasp.path().safePath(base, userPath, opts);
    } catch (e) {
      guard._helperRefused(e);
      throw e;
    }
  };
  wall.protectMongo = (client, opts) => rasp.nosql().protectMongo(guard, client, opts);
  wall.checkQuery = (doc, opts) => rasp.nosql().checkQuery(doc, opts);
  wall.protectOutbound = (opts) => rasp.outbound().protectOutbound(guard, opts);
  wall.fetch = (url, init, opts) => rasp.outbound().safeFetch(guard, url, init, opts);
  wall.checkUrl = (url, opts) => rasp.outbound().checkUrl(url, opts);

  // ---- inspection of anything that is not an HTTP request ------------------------------------------
  wall.check = (value, location) => guard.check(value, location);
  wall.checkData = (data) => guard.checkData(data);
  // Inherits from the module, so the heavy parts (output, stream, tools, cost) still load on first use.
  wall.llm = Object.create(llm);
  wall.llm.budget = (name, opts) => guard.budget(name, opts);
  wall.llm.costBudget = (name, opts) => guard.costBudget(name, opts);
  wall.llm.conversations = () => guard.conversations;
  wall.llm.tools = (spec) => llm.toolFirewall(spec);

  // ---- control -------------------------------------------------------------------------------------
  wall.on = (event, fn) => { guard.on(event, fn); return wall; };
  wall.off = (event, fn) => { guard.off(event, fn); return wall; };
  wall.ban = (addr, duration, reason) => guard.ban(addr, duration, reason);
  wall.unban = (addr) => guard.unban(addr);
  wall.isBanned = (addr) => guard.isBanned(addr);
  wall.bans = () => guard.bans();
  wall.strike = (target, points, reason) => guard.strike(target, points, reason);
  wall.recordAuthFailure = (req, account) => guard.recordAuthFailure(req, account);
  /** Issue a double-submit CSRF token, set its cookie, and return the token for the form or header. */
  wall.csrfToken = (req, res) => {
    const c = guard.cfg.csrf;
    if (c === null || c.token === null) throw new Error('ironwall: csrfToken() needs csrf.token (or csrf.mode "token") in the options');
    // The request carries the credential the token is bound to; without it the token would
    // verify for any other session.
    const issued = csrf().issueToken(c, req);
    if (res !== undefined && res !== null && typeof res.setHeader === 'function') {
      const prev = res.getHeader('set-cookie');
      const list = prev === undefined ? [] : (Array.isArray(prev) ? prev.slice() : [String(prev)]);
      list.push(issued.cookie);
      res.setHeader('Set-Cookie', list);
    }
    return issued.token;
  };
  wall.verifyCsrf = (req, body) => csrf().verifyToken(guard.cfg.csrf, req, body === undefined ? null : body);
  wall.budget = (name, opts) => guard.budget(name, opts);
  wall.stats = () => guard.stats();
  wall.rules = () => guard.rules();
  wall.info = (req) => guard.info(req);
  wall.runInContext = (req, fn) => guard.runInContext(req, fn);
  wall.unguarded = (fn) => guard.unguarded(fn);
  wall.close = () => guard.close();

  // ---- policy and protection modules -------------------------------------------------------------
  wall.policy = {
    /** The state a rule is in: 'off', 'learn', 'guard' or 'block'. */
    state: (rule) => guard.policy.stateFor(String(rule).toLowerCase(), null),
    /** Move a rule at run time (configuration still wins). */
    move: (rule, state, reason) => guard.policy.move(rule, state, reason),
    restore: (rule) => guard.policy.restore(rule),
    /** Every rule the modules declared, with its title, certainty and state. */
    rules: () => guard.policy.list().map((r) => Object.assign({}, r, { state: guard.policy.stateFor(r.id.replace(/\.\*$/, '.x'), null) })),
    /** Until `until` (a Date or epoch milliseconds) every rule only reports. 0 ends it. */
    monitorOnly: (until) => guard.policy.monitorOnly(until instanceof Date ? until.getTime() : Number(until) || 0)
  };
  /** What the firewall found out at startup: findings per module and the open decisions. */
  wall.report = () => guard.startup();
  // wall.<module> is what each protection module offers the application.
  for (const name of Object.keys(guard.modules.api)) {
    if (wall[name] === undefined) wall[name] = guard.modules.api[name];
  }

  // ---- helpers the application calls where the firewall cannot see the value ------------------------
  Object.defineProperty(wall, 'safe', { enumerable: true, get: () => safe() });

  // ---- TLS ---------------------------------------------------------------------------------------------
  wall.tls = (opts) => tls().tlsOptions(opts);
  wall.tlsInfo = (reqOrSocket) => tls().connectionInfo(reqOrSocket && reqOrSocket.socket ? reqOrSocket.socket : reqOrSocket);
  wall.pqStatus = () => tls().pqStatus();
  return wall;
}

ironwall.ironwall = ironwall;
ironwall.default = ironwall;
ironwall.Guard = Guard;
ironwall.Engine = Engine;
ironwall.IronwallError = IronwallError;
ironwall.llm = llm;
ironwall.checkQuery = (doc, opts) => rasp.nosql().checkQuery(doc, opts);
ironwall.ip = { parse: ip.parseIp, classify: (addr) => ip.classify(typeof addr === 'string' ? ip.parseIp(addr) : addr), CidrSet: ip.CidrSet, CLOUDFLARE_RANGES: ip.CLOUDFLARE_RANGES };
ironwall.safePath = (base, userPath, opts) => rasp.path().safePath(base, userPath, opts);
ironwall.checkUrl = (url, opts) => rasp.outbound().checkUrl(url, opts);
ironwall.tls = (opts) => tls().tlsOptions(opts);
ironwall.pqStatus = () => tls().pqStatus();
ironwall.tlsInfo = (socket) => tls().connectionInfo(socket && socket.socket ? socket.socket : socket);
ironwall.CTX = CTX;
/** Escaping, safe merging and running a program without a shell: ironwall.safe.shellArg(value). */
Object.defineProperty(ironwall, 'safe', { enumerable: true, get: () => safe() });
ironwall.version = require('./package.json').version;

module.exports = ironwall;
