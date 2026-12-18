'use strict';

/**
 * Observability: what the firewall saw, what it did about it, and how long it took.
 *
 * It decides nothing. It counts every decision per rule, measures how much time inspection
 * costs, keeps the last decisions per client so an incident can be exported, turns the
 * event stream into a small number of alerts instead of a flood, and writes every record
 * into a hash chain so that an edit to the log can be found afterwards.
 *
 * Everything is in memory and bounded. Nothing here calls the network: records go to a
 * local file only when one is configured, and that write is queued off the request path.
 *
 * Rows: OBS-01 (one event schema), OBS-02 (tamper-evident log), OBS-04 (correlation id),
 * OBS-06 (alert rules), OBS-08 (redacted samples), OBS-09 (auth and access records),
 * OBS-10 (heartbeat, rule-set hash), OBS-11 (metrics), OBS-15 (time to block),
 * OBS-16 (incident export), OBS-17 (health).
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');

const R = require('../core/request');
const { Metrics } = require('../obs/metrics');
const schema = require('../obs/schema');
const { Chain, verify, parseLines } = require('../obs/chain');
const { redact, safePath, safeHeaders } = require('../obs/redact');
const { Incidents } = require('../obs/incidents');
const { Alerts, buildRules } = require('../obs/alerts');
const CTX = Symbol.for('ironwall.context');
const render = require('../obs/render');

const NS_PER_MICRO = 1000n;
const HEARTBEAT_MS = 300000;           // five minutes between heartbeats
const DEDUPE_KEYS = 1000;              // bounded: the dedupe table is swept with the rest
const MAX_QUEUE = 2000;                // records waiting to reach the log file
const REQUEST_ID = /^[A-Za-z0-9._:-]{8,64}$/;
const TRACEPARENT = /^00-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/;

function positive(value, name) {
  if (!(typeof value === 'number' && Number.isFinite(value) && value > 0)) throw new TypeError('ironwall: obs.' + name + ' must be a positive number');
  return value;
}

function rate(value, name) {
  if (!(typeof value === 'number' && value > 0 && value <= 1)) throw new TypeError('ironwall: obs.' + name + ' must be a share above 0 and at most 1');
  return value;
}

module.exports = {
  name: 'obs',
  rules: [],

  configure(options, cfg) {
    const o = options === undefined ? {} : options;
    if (o === null || typeof o !== 'object' || Array.isArray(o)) throw new TypeError('ironwall: obs must be an object of settings');
    const known = ['service', 'events', 'sample', 'dedupeMs', 'floodPerSecond', 'incidents', 'audit', 'alerts', 'latency', 'heartbeatMs'];
    for (const k of Object.keys(o)) if (!known.includes(k)) throw new TypeError('ironwall: unknown option obs.' + k + ' (known: ' + known.join(', ') + ')');

    const sample = Object.assign({ block: 1, guard: 1, learn: 1 }, o.sample || {});
    for (const k of Object.keys(sample)) {
      if (!['block', 'guard', 'learn'].includes(k)) throw new TypeError('ironwall: unknown option obs.sample.' + k);
      rate(sample[k], 'sample.' + k);
    }
    const incidents = Object.assign({ clients: 500, perClient: 20, idleMs: 900000 }, o.incidents || {});
    for (const k of ['clients', 'perClient', 'idleMs']) positive(incidents[k], 'incidents.' + k);

    const auditIn = o.audit === undefined ? {} : o.audit;
    if (auditIn === null || typeof auditIn !== 'object') throw new TypeError('ironwall: obs.audit must be an object');
    const audit = Object.assign({ chain: true, file: null, keyed: false, headers: false }, auditIn);
    if (audit.file !== null && typeof audit.file !== 'string') throw new TypeError('ironwall: obs.audit.file must be a path or null');
    if (typeof audit.chain !== 'boolean') throw new TypeError('ironwall: obs.audit.chain must be true or false');
    if (typeof audit.keyed !== 'boolean') throw new TypeError('ironwall: obs.audit.keyed must be true or false');
    if (typeof audit.headers !== 'boolean') throw new TypeError('ironwall: obs.audit.headers must be true or false');

    let alertRules = [];
    const a = o.alerts;
    if (a === false) alertRules = [];
    else if (a === undefined || a === true) alertRules = buildRules(undefined, true);
    else if (Array.isArray(a)) alertRules = buildRules(a, true);
    else if (typeof a === 'object' && a !== null) alertRules = buildRules(a.rules, a.defaults !== false);
    else throw new TypeError('ironwall: obs.alerts must be false, an array of rules, or { defaults, rules }');

    if (o.service !== undefined && typeof o.service !== 'string') throw new TypeError('ironwall: obs.service must be a string');
    if (o.latency !== undefined && typeof o.latency !== 'boolean') throw new TypeError('ironwall: obs.latency must be true or false');

    return {
      service: o.service || process.env.IRONWALL_SERVICE || 'ironwall',
      events: o.events === undefined ? 500 : positive(o.events, 'events'),
      sample,
      dedupeMs: o.dedupeMs === undefined ? 1000 : positive(o.dedupeMs, 'dedupeMs'),
      floodPerSecond: o.floodPerSecond === undefined ? 200 : positive(o.floodPerSecond, 'floodPerSecond'),
      incidents,
      audit,
      alertRules,
      latency: o.latency !== false,
      heartbeatMs: o.heartbeatMs === undefined ? HEARTBEAT_MS : positive(o.heartbeatMs, 'heartbeatMs'),
      mode: cfg.mode
    };
  },

  create(guard, settings) {
    return new Obs(guard, settings);
  }
};

class Obs {
  constructor(guard, settings) {
    this.guard = guard;
    this.s = settings;
    const now = Date.now();
    this.metrics = new Metrics(now);
    this.incidents = new Incidents(settings.incidents);
    this.chain = settings.audit.chain ? new Chain({ secret: settings.audit.keyed ? guard.cfg.secret : null }) : null;
    this.alerts = new Alerts(settings.alertRules, { onAlert: (alert) => this._onAlert(alert) });
    this.ring = new Array(settings.events);
    this.ringAt = 0;
    this.ringFilled = 0;
    this.dedupe = new Map();          // signal|client -> { at, rec }
    this.sampleCount = { block: 0, guard: 0, learn: 0 };
    this.floodSecond = 0;
    this.floodCount = 0;
    this.gapPending = 0;
    this.queue = [];
    this.writing = false;
    this.queueDropped = 0;
    this.instance = crypto.createHash('sha256').update(os.hostname() + ':' + process.pid).digest('hex').slice(0, 12);
    this.lastHeartbeat = now;
    this.lastHeartbeatRequests = 0;
    this.quiet = false;
    this.policyHash = '';
    this.startedAt = now;

    // Bans, unbans and internal faults are announced by the guard itself and never reach the
    // module event hook, so they are picked up here instead: the audit log is complete.
    this._onBan = (e) => this._safe(() => this._emitRecord({ type: 'ban', action: 'block', signal: 'ip.ban', severity: 'high', client: { key: e.key, ip: '', actor: '' }, detail: 'reason ' + String(e.reason).slice(0, 40) + ', offence ' + e.offences }, true));
    this._onUnban = (e) => this._safe(() => this._emitRecord({ type: 'unban', action: 'observe', signal: 'ip.unban', client: { key: e.key, ip: '', actor: '' }, detail: '' }, true));
    this._onFault = (e) => this._safe(() => {
      this.metrics.faults++;
      this._emitRecord({ type: 'fault', action: 'observe', signal: 'internal.' + String(e.where || 'unknown').slice(0, 32), detail: redact(guard.cfg.secret, String((e.error && e.error.message) || e.error || ''), 120) }, true);
    });
    guard.on('ban', this._onBan);
    guard.on('unban', this._onUnban);
    guard.on('fault', this._onFault);
  }

  /** Nothing inside observability may take a request or the guard down. */
  _safe(fn) {
    try { fn(); } catch (_) { /* a counter that cannot be written is not worth an outage */ }
  }

  // ---- hooks -----------------------------------------------------------------------------

  start(report) {
    const cfg = this.guard.cfg;
    this.policyHash = this._policyHash();
    report.add({ module: 'obs', level: 'ok', check: 'Metrics', detail: 'counters, per-rule findings and latency histograms are on; read them with wall.obs.metrics() or wall.obs.metrics({ format: "prometheus" })' });
    report.add({ module: 'obs', level: 'ok', check: 'Security events', detail: 'schema v' + schema.SCHEMA_VERSION + ', service "' + this.s.service + '", instance ' + this.instance });
    if (this.chain !== null) {
      report.add({ module: 'obs', level: 'ok', check: 'Audit log', detail: 'records are hash-chained in memory' + (this.s.audit.file ? ' and appended to ' + this.s.audit.file : '') + '; verify with wall.obs.verify() or "ironwall metrics verify <file>"' });
    } else {
      report.add({ module: 'obs', level: 'warn', check: 'Audit log', detail: 'the hash chain is switched off (obs.audit.chain: false): an edited log cannot be detected' });
    }
    if (this.s.audit.file === null) {
      report.decision({
        id: 'obs.audit-destination', module: 'obs',
        question: 'Where should the tamper-evident security log be kept, and for how long?',
        suggestion: 'Set obs.audit.file to a path on a volume the application cannot rewrite, ship the lines to your log system, and record the head hash (wall.obs.verify().head) somewhere else so that a rewritten file is noticed.',
        evidence: 'records are chained in memory only; they are lost when the process stops'
      });
    }
    if (cfg.mode !== 'block' && process.env.NODE_ENV === 'production') {
      report.add({ module: 'obs', level: 'warn', check: 'Enforcement', detail: 'mode is "' + cfg.mode + '" in production: findings are reported, nothing is refused' });
    }
    this._emitRecord({
      type: 'heartbeat', action: 'observe', signal: 'config.loaded', severity: 'info',
      detail: 'mode ' + cfg.mode + ', sensitivity ' + cfg.sensitivity + ', rules ' + this.guard.engine.rules.length + ', policy ' + this.policyHash
    }, true);
  }

  /** First point of a request this module sees: one counter and one clock read. */
  pre(ctx) {
    this.metrics.requests++;
    this.metrics.lastRequestAt = ctx.now;
    if (this.s.latency) ctx.obsStart = process.hrtime.bigint();
    return null;
  }

  /** The built-in head checks and every other module's head hook have run by now. */
  head(ctx) {
    if (ctx.obsStart !== undefined) this.metrics.head.observe(Number((process.hrtime.bigint() - ctx.obsStart) / NS_PER_MICRO));
    return null;
  }

  body(ctx) {
    if (ctx.obsStart !== undefined) this.metrics.body.observe(Number((process.hrtime.bigint() - ctx.obsStart) / NS_PER_MICRO));
    return null;
  }

  /** The response has been sent: time it, count it, and write the records the audit needs. */
  done(ctx, status) {
    const m = this.metrics;
    m.inspected++;
    m.countStatus(status);
    if (ctx.obsStart !== undefined) m.request.observe(Number((process.hrtime.bigint() - ctx.obsStart) / NS_PER_MICRO) / 1000);
    const now = Date.now();

    // A client the firewall held back that came back and was served is the signal that the
    // guard state did its job rather than turning a real user away.
    if (status < 400 && this.incidents.size !== 0 && this.incidents.wasGuarded(ctx.ipKey, now, 300000)) {
      m.challengesPassed++;
      this.incidents.clearGuard(ctx.ipKey);
    }

    // OBS-09: sign-ins and the application's own refusals are recorded whatever else happened.
    if (ctx.isAuthRoute) {
      const failed = status === 401 || status === 403 || status === 400 || status === 429;
      this._emitRecord({
        type: 'auth', action: 'observe', signal: failed ? 'auth.failed' : 'auth.success',
        severity: failed ? 'low' : 'info', request: this._request(ctx, status), client: this._client(ctx),
        correlationId: this.correlationId(ctx.req), detail: ''
      }, true);
    } else if (status === 401 || status === 403) {
      this._emitRecord({
        type: 'access', action: 'observe', signal: 'access.denied', severity: 'low',
        request: this._request(ctx, status), client: this._client(ctx),
        correlationId: this.correlationId(ctx.req), detail: 'refused by the application'
      }, true);
    }
  }

  /** Every decision the firewall reports. */
  event(event, ctx) {
    const m = this.metrics;
    const now = Date.now();
    m.lastEventAt = now;
    m.events.reported++;
    const action = event.action === 'block' ? 'block' : (event.action === 'guard' ? 'guard' : 'learn');
    if (action === 'block') m.blocked++;
    else if (action === 'guard') m.guarded++;
    else m.learned++;
    m.rule(event.reason, action, now);

    const key = ctx !== null && ctx !== undefined ? ctx.ipKey : (event.ip || 'unknown');
    const category = schema.category(event.reason);
    // OBS-15: how long the source was at it before the firewall stopped it.
    const first = this.incidents.firstSeen(key, category, now);
    if (action === 'block') m.timeToBlock.observe(category, now - first);

    const rec = this._record({
      type: 'decision', action, signal: event.reason, severity: action === 'block' ? 'high' : (action === 'guard' ? 'medium' : 'low'),
      incident: event.id, risk: event.risk || 0,
      client: ctx ? this._client(ctx) : { ip: event.ip || '', key, actor: '' },
      request: ctx ? this._request(ctx, event.status) : { method: event.method || '', host: event.host || '', path: safePath(event.url || ''), route: '', status: event.status || 0 },
      correlationId: ctx ? this.correlationId(ctx.req) : '',
      detail: redact(this.guard.cfg.secret, event.detail || '', 160),
      time: event.time
    });
    this.incidents.add(key, rec, now);
    this._store(rec, now, false);
  }

  sweep(now) {
    this.incidents.sweep(now);
    this.alerts.sweep(now);
    for (const [k, v] of this.dedupe) if (now - v.at > this.s.dedupeMs * 10) this.dedupe.delete(k);
    if (this.dedupe.size > DEDUPE_KEYS) this.dedupe.clear();
    if (now - this.lastHeartbeat >= this.s.heartbeatMs) this.heartbeat(now);
  }

  // ---- records ---------------------------------------------------------------------------

  _client(ctx) {
    return {
      ip: ctx.ip || '',
      key: ctx.ipKey || '',
      // The account is never written down: a keyed hash still ties the records of one actor together.
      actor: ctx.account ? R.hmac(this.guard, ctx.account).slice(0, 16) : ''
    };
  }

  _request(ctx, status) {
    const req = ctx.req;
    return {
      method: ctx.upgrade ? 'WEBSOCKET' : (req && req.method) || '',
      host: ctx.host || '',
      path: safePath(req ? req.url || '' : ctx.path || ''),
      route: ctx.route !== null && ctx.route !== undefined ? String(ctx.route.pattern || '') : '',
      status: status || 0
    };
  }

  _record(fields) {
    return schema.record(Object.assign({ service: this.s.service, instance: this.instance }, fields));
  }

  /** Build and store a record that did not come from a decision. */
  _emitRecord(fields, always) {
    const rec = this._record(fields);
    this._store(rec, Date.now(), always === true);
  }

  /**
   * Put a record in the ring, the chain and the file, unless sampling, de-duplication or the
   * flood cap says it adds nothing. Audit-class records (`always`) pass all three.
   */
  _store(rec, now, always) {
    const m = this.metrics;
    if (!always) {
      const dkey = rec.signal + '|' + rec.client.key;
      const prev = this.dedupe.get(dkey);
      if (prev !== undefined && now - prev.at < this.s.dedupeMs) {
        prev.rec.repeats++;
        prev.at = now;
        m.events.deduped++;
        return null;
      }
      const bucket = rec.action === 'block' ? 'block' : (rec.action === 'guard' ? 'guard' : 'learn');
      const share = this.s.sample[bucket];
      if (share < 1) {
        this.sampleCount[bucket] += share;
        if (this.sampleCount[bucket] < 1) { m.events.sampledOut++; return null; }
        this.sampleCount[bucket] -= 1;
      }
      const second = Math.floor(now / 1000);
      if (second !== this.floodSecond) {
        if (this.gapPending > 0) {
          const dropped = this.gapPending;
          this.gapPending = 0;
          this._store(this._record({ type: 'gap', action: 'observe', signal: 'obs.events-dropped', severity: 'medium', detail: dropped + ' events were not recorded in one second (flood cap ' + this.s.floodPerSecond + ')' }), now, true);
        }
        this.floodSecond = second;
        this.floodCount = 0;
      }
      if (++this.floodCount > this.s.floodPerSecond) { m.events.dropped++; this.gapPending++; return null; }
      if (prev === undefined) {
        if (this.dedupe.size >= DEDUPE_KEYS) this.dedupe.clear();
        this.dedupe.set(dkey, { at: now, rec });
      } else { prev.at = now; prev.rec = rec; }
    }

    m.events.stored++;
    this.ring[this.ringAt] = rec;
    this.ringAt = (this.ringAt + 1) % this.s.events;
    if (this.ringFilled < this.s.events) this.ringFilled++;
    let entry = null;
    if (this.chain !== null) {
      entry = this.chain.append(rec);
      if (this.s.audit.file !== null) this._queue(entry);
    }
    this.alerts.observe(rec, now);
    // Anyone who wants the records as they happen: wall.on('security', fn). Off the request
    // path means off the network: a listener that does I/O must do it asynchronously.
    this.guard.emit('security', rec);
    return entry;
  }

  _onAlert(alert) {
    this._safe(() => {
      this.guard.emit('alert', alert);
      const rec = this._record({
        type: 'alert', action: 'observe', signal: alert.rule, severity: alert.severity,
        detail: alert.state + ': ' + alert.title + ' (' + alert.count + ' in ' + Math.round(alert.windowMs / 1000) + 's, threshold ' + alert.threshold + ', group ' + alert.group + ')'
      });
      // Alerts never pass through the alert layer again: that is how a loop is avoided.
      this.metrics.events.stored++;
      this.ring[this.ringAt] = rec;
      this.ringAt = (this.ringAt + 1) % this.s.events;
      if (this.ringFilled < this.s.events) this.ringFilled++;
      if (this.chain !== null) {
        const entry = this.chain.append(rec);
        if (this.s.audit.file !== null) this._queue(entry);
      }
      this.guard.emit('security', rec);
    });
  }

  // ---- the log file ----------------------------------------------------------------------

  _queue(entry) {
    if (this.queue.length >= MAX_QUEUE) { this.queueDropped++; return; }
    this.queue.push(Chain.line(entry));
    if (!this.writing) this._flush();
  }

  _flush() {
    if (this.queue.length === 0) { this.writing = false; return; }
    this.writing = true;
    const text = this.queue.join('\n') + '\n';
    this.queue.length = 0;
    fs.appendFile(this.s.audit.file, text, (err) => {
      if (err) {
        this.writing = false;
        this.guard._warnOnce('obs-audit-file', 'the security log at ' + this.s.audit.file + ' could not be written (' + err.code + '); records stay in memory only');
        return;
      }
      this._flush();
    });
  }

  // ---- health ----------------------------------------------------------------------------

  _policyHash() {
    try {
      const parts = [];
      for (const r of this.guard.policy.list()) parts.push(r.id + ':' + this.guard.policy.stateFor(r.id.replace(/\.\*$/, '.x'), null));
      parts.push('engine:' + this.guard.engine.rules.length);
      return crypto.createHash('sha256').update(parts.sort().join('\n')).digest('hex').slice(0, 16);
    } catch (_) { return ''; }
  }

  /** A record that says the firewall is alive, what it is enforcing, and whether that changed. */
  heartbeat(nowMs) {
    const now = nowMs === undefined ? Date.now() : nowMs;
    const m = this.metrics;
    const since = m.requests - this.lastHeartbeatRequests;
    const hash = this._policyHash();
    const changed = this.policyHash !== '' && hash !== this.policyHash;
    this.policyHash = hash;
    this.lastHeartbeat = now;
    this.lastHeartbeatRequests = m.requests;
    const rec = this._record({
      type: 'heartbeat', action: 'observe', signal: 'obs.heartbeat', severity: 'info',
      detail: 'mode ' + this.guard.cfg.mode + ', policy ' + hash + ', requests +' + since + ', blocked ' + m.blocked + ', alerts ' + this.alerts.active().length
    });
    this._store(rec, now, true);
    if (changed) {
      this._emitRecord({ type: 'alert', action: 'observe', signal: 'obs.policy-changed', severity: 'high', detail: 'the loaded rule set or a rule state changed while the process was running (now ' + hash + ')' }, true);
    }
    // A middleware that stops seeing requests after it has seen them is either unregistered
    // or bypassed; the application may well still be serving.
    if (since === 0 && m.requests > 0 && !this.quiet) {
      this.quiet = true;
      this._emitRecord({ type: 'alert', action: 'observe', signal: 'obs.traffic-stopped', severity: 'medium', detail: 'no request reached the firewall for ' + Math.round(this.s.heartbeatMs / 1000) + 's after ' + m.requests + ' requests' }, true);
    } else if (since > 0) this.quiet = false;
    return rec;
  }

  // ---- what the application can ask for ----------------------------------------------------

  /**
   * The id that ties this request to the rest of the system: the one the caller sent, when it
   * is well formed **and came through a proxy this deployment trusts**, or one minted for the
   * request. Worked out on first use, not per request.
   *
   * The trust test is the point. These records are hash-chained so that an operator can rely on
   * them; an id taken from a header any client can set lets that client stamp every record of
   * theirs with one value, or with somebody else's. Behind a proxy that is named in
   * `trustProxy`, the header is the proxy's and carries the correlation it is there for.
   */
  correlationId(req) {
    if (req === null || req === undefined) return '';
    if (req.obsCorrelationId !== undefined) return req.obsCorrelationId;
    let id = '';
    const headers = req.headers;
    const ctx = req[CTX];
    // Only a proxy somebody named: an unnamed one passes the client's own header through, and a
    // client that can stamp this id writes its own value into every record of the audit chain.
    const trusted = ctx !== undefined && ctx !== null && ctx.client !== undefined && ctx.client !== null && ctx.client.hostTrusted === true;
    if (trusted && headers !== undefined && headers !== null) {
      const given = headers['x-request-id'] || headers['x-correlation-id'];
      if (typeof given === 'string' && REQUEST_ID.test(given)) id = given;
      if (id === '') {
        const tp = headers.traceparent;
        if (typeof tp === 'string') {
          const m = TRACEPARENT.exec(tp);
          if (m !== null) id = m[1];
        }
      }
    }
    if (id === '') id = crypto.randomBytes(8).toString('hex');
    try { Object.defineProperty(req, 'obsCorrelationId', { value: id, enumerable: false, configurable: true }); } catch (_) { return id; }
    return id;
  }

  recent(limit) {
    const out = [];
    const n = this.ringFilled;
    for (let i = 0; i < n; i++) {
      const rec = this.ring[(this.ringAt - n + i + this.s.events * 2) % this.s.events];
      if (rec !== undefined) out.push(rec);
    }
    return limit === undefined ? out : out.slice(Math.max(0, out.length - limit));
  }

  snapshot(now) {
    const s = this.metrics.snapshot(now === undefined ? Date.now() : now);
    s.service = this.s.service;
    s.instance = this.instance;
    s.schema = schema.SCHEMA_VERSION;
    s.mode = this.guard.cfg.mode;
    s.sensitivity = this.guard.cfg.sensitivity;
    s.rulesLoaded = this.guard.engine.rules.length;
    s.policyHash = this.policyHash;
    s.incidents = { clients: this.incidents.size, records: this.incidents.records };
    s.alerts = { firing: this.alerts.active().length, fired: this.alerts.fired, resolved: this.alerts.resolved };
    s.audit = this.chain === null
      ? { chained: false, records: 0, head: '', file: null, queueDropped: 0 }
      : { chained: true, records: this.chain.seq, head: this.chain.head, file: this.s.audit.file, queueDropped: this.queueDropped };
    return s;
  }

  get api() {
    const self = this;
    return {
      /** Counters, per-rule findings and latency. `format` 'json' or 'prometheus' returns text. */
      metrics(opts) {
        const format = opts && opts.format;
        const snap = self.snapshot();
        return format === undefined || format === 'object' ? snap : render.render(snap, format);
      },
      /** The Prometheus text exposition of the same numbers. */
      prometheus() { return render.prometheus(self.snapshot()); },
      /** The most recent security events, oldest first. */
      events(limit) { return self.recent(limit); },
      /** The event schema: its version, and the same thing as JSON Schema. */
      schema: { version: schema.SCHEMA_VERSION, json: () => schema.jsonSchema(), problems: (rec) => schema.problems(rec), valid: (rec) => schema.valid(rec) },
      /** One line per client the firewall has decided something about. */
      incidents(limit) { return self.incidents.list(limit); },
      /** Everything known about one client: timeline, rules, accounts touched (OBS-16). */
      incident(key) {
        const pack = self.incidents.get(String(key));
        if (pack === null) return null;
        pack.service = self.s.service;
        pack.instance = self.instance;
        pack.exportedAt = new Date().toISOString();
        pack.schema = schema.SCHEMA_VERSION;
        return pack;
      },
      /** Alerts that are firing now. */
      alerts() { return self.alerts.active(); },
      /** Check the in-memory hash chain. */
      verify() {
        if (self.chain === null) return { ok: false, entries: 0, head: '', brokenAt: -1, reason: 'the hash chain is switched off (obs.audit.chain: false)' };
        return { ok: true, entries: self.chain.seq, head: self.chain.head, brokenAt: -1, reason: '' };
      },
      /** Check a log file written by this firewall. Returns a promise. */
      async verifyFile(file) {
        const text = await fs.promises.readFile(file === undefined ? self.s.audit.file : file, 'utf8');
        const { entries, bad } = parseLines(text);
        const result = verify(entries, { secret: self.s.audit.keyed ? self.guard.cfg.secret : null });
        if (bad.length !== 0 && result.ok) return { ok: false, entries: result.entries, head: result.head, brokenAt: bad[0], reason: 'line ' + bad[0] + ' is not a record' };
        return result;
      },
      /** The id that ties a request to the rest of the system (OBS-04). */
      correlationId(req) { return self.correlationId(req && req.raw ? req.raw : req); },
      /** Force a heartbeat record now. */
      heartbeat() { return self.heartbeat(); },
      /** Is the firewall still seeing traffic, and is it enforcing what it was started with? */
      health() {
        const m = self.metrics;
        const now = Date.now();
        return {
          ok: !self.quiet && m.faults === 0,
          mode: self.guard.cfg.mode,
          service: self.s.service,
          instance: self.instance,
          policyHash: self.policyHash,
          requests: m.requests,
          faults: m.faults,
          seeingTraffic: !self.quiet,
          lastRequestAgoMs: m.lastRequestAt === 0 ? null : now - m.lastRequestAt,
          lastEventAgoMs: m.lastEventAt === 0 ? null : now - m.lastEventAt,
          alertsFiring: self.alerts.active().length,
          auditRecords: self.chain === null ? 0 : self.chain.seq,
          auditHead: self.chain === null ? '' : self.chain.head
        };
      },
      /** Redact a value the application wants to log itself. */
      redact(text) { return redact(self.guard.cfg.secret, String(text === undefined ? '' : text), 300); },
      /** Headers of a request, with credentials reduced to a keyed hash (OBS-08). */
      safeHeaders(req) { return safeHeaders(self.guard.cfg.secret, req && req.headers ? req.headers : {}); }
    };
  }
}
