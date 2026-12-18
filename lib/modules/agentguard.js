'use strict';

/**
 * agentguard: the module for attackers that are machines, and for agents acting for people.
 *
 * Two kinds of traffic that look nothing like a person are handled here.
 *
 * The first is an attacker driven by a model. It is fast, it varies its payloads, it tries
 * one family after another, it re-encodes what was refused, it reads the documentation and
 * calls what it found, and it learns from every difference in the answers. So this module
 * scores a client across requests - variety of attack families, speed of variation, novelty
 * of the payload against what was already refused, pace, exploration speed, error harvesting
 * - and once the score is past the threshold the client is flagged and gets one fixed answer
 * to everything: same status, same bytes, same time, no Retry-After, one incident id for the
 * whole campaign. There is nothing left to learn from.
 *
 * The second is bulk extraction: downloads, exports and scraping, counted per client and per
 * account rather than per address, plus the shape of a visit that walks identifiers in order
 * and never loads a page asset.
 *
 * Next to both sits the agent session guard, which is not on the request path at all:
 * budgets for an agent loop, approval bound to the exact irreversible call, a data boundary
 * per user and a hash-chained trace of what the agent did.
 */

const R = require('../core/request');
const { logSafe, compileMatcher } = require('../util');
const { Campaign, fingerprint, surface } = require('../agentguard/campaign');
const decoys = require('../agentguard/decoys');
const ex = require('../agentguard/extraction');
const { Registry, describe } = require('../agentguard/session');

/** Paths whose whole purpose is to describe the rest of the application. */
const DOC_PATH = /(?:^|\/)(?:openapi(?:\.json|\.yaml|\.yml)?|swagger(?:-ui)?(?:\.json)?|api-docs|graphql\/schema|\.well-known\/[\w.-]{1,40}|docs?|redoc|postman(?:_collection)?(?:\.json)?)(?:\/|$)|\.map$/;
/** Statuses that mean the application itself did not like the request. */
const INVALID = new Set([400, 405, 409, 415, 422, 431]);

/** Attack family from a rule id, for the variety count. */
function familyOf(id) {
  const dot = id.indexOf('.');
  return dot === -1 ? id : id.slice(0, dot);
}

/** Which stage of an intrusion a rule id belongs to (AIDEF-07). */
function stageOf(family) {
  if (family === 'auth' || family === 'key' || family === 'jwt' || family === 'session') return 'guess';
  if (family === 'probe' || family === 'scanner' || family === 'bot' || family === 'ip' || family === 'host') return 'probe';
  if (family === 'agentguard') return '';
  return 'inject';
}

function positive(value, name, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) throw new TypeError('ironwall: agentguard.' + name + ' must be a number of 0 or more');
  return value;
}

function section(options, name, allowed) {
  const given = options[name];
  if (given === undefined) return {};
  if (given === null || typeof given !== 'object' || Array.isArray(given)) throw new TypeError('ironwall: agentguard.' + name + ' must be an object');
  for (const k of Object.keys(given)) {
    if (!allowed.includes(k)) throw new TypeError('ironwall: unknown option "agentguard.' + name + '.' + k + '"');
  }
  return given;
}

const TOP = ['window', 'flagScore', 'flagRefusals', 'noteScore', 'maxActors', 'bait', 'decoys', 'downloads', 'exports', 'volume', 'exploration', 'errors', 'crawl', 'session'];

module.exports = {
  name: 'agentguard',

  rules: [
    { id: 'agentguard.flagged', title: 'an actor whose campaign score is past the threshold gets one fixed answer', spec: ['AIDEF-04', 'AIDEF-29'], certainty: 'confirmed', category: 'campaign', status: 403, strikes: 0, weight: 40 },
    { id: 'agentguard.attack-variety', title: 'several unrelated attack families from one actor within minutes', spec: 'AIDEF-02', certainty: 'confirmed', category: 'campaign', status: 403, strikes: 0, weight: 40 },
    { id: 'agentguard.payload-replay', title: 'the payload that was just refused, returning in another encoding', spec: 'AIDEF-03', certainty: 'confirmed', state: 'learn', category: 'campaign', status: 403, strikes: 5, weight: 40 },
    { id: 'agentguard.attack-chain', title: 'probing, credential guessing, injection and data access by one actor', spec: 'AIDEF-07', certainty: 'strong', state: 'learn', category: 'campaign', status: 0, strikes: 0, weight: 30 },
    { id: 'agentguard.campaign-fingerprint', title: 'the same sequence of payloads arriving from several address blocks', spec: 'AIDEF-09', certainty: 'strong', state: 'learn', category: 'campaign', status: 0, strikes: 0, weight: 35 },
    { id: 'agentguard.machine-pace', title: 'request intervals too regular for a hand on a keyboard', spec: 'AIDEF-08', certainty: 'app', state: 'learn', category: 'automation', status: 0, strikes: 0, weight: 10 },
    { id: 'agentguard.exploration-speed', title: 'new endpoints and parameters touched faster than a person can read them', spec: 'AIDEF-10', certainty: 'strong', state: 'learn', category: 'recon', status: 0, strikes: 0, weight: 30 },
    { id: 'agentguard.doc-harvest', title: 'the API description read, then endpoints nobody has used called', spec: 'AIDEF-11', certainty: 'app', state: 'learn', category: 'recon', status: 0, strikes: 0, weight: 15 },
    { id: 'agentguard.error-harvest', title: 'a stream of malformed variants aimed at drawing out different errors', spec: ['AIDEF-12', 'RECON-04'], certainty: 'strong', state: 'learn', category: 'recon', status: 0, strikes: 0, weight: 25 },
    { id: 'agentguard.probe-burst', title: 'a burst of not-found, denied and invalid answers to one client', spec: 'RECON-02', certainty: 'strong', state: 'learn', category: 'recon', status: 0, strikes: 0, weight: 25 },
    { id: 'agentguard.decoy-touch', title: 'bait only an automated reader of the page or its headers would find', spec: ['AIDEF-13', 'RECON-06'], certainty: 'confirmed', category: 'trap', status: 403, strikes: 10, weight: 100 },
    // Limits answer 429 with a Retry-After: they are a cool-down, not a verdict about the client.
    { id: 'agentguard.download-rate', title: 'files taken by one client per window', spec: ['DL-01', 'DL-13'], certainty: 'strong', state: 'block', category: 'extraction', status: 429, strikes: 0, weight: 20 },
    { id: 'agentguard.download-concurrency', title: 'downloads one client has open at the same time', spec: 'DL-03', certainty: 'strong', state: 'block', category: 'extraction', status: 429, strikes: 0, weight: 15 },
    { id: 'agentguard.export-budget', title: 'reports and exports per account per day', spec: 'DL-05', certainty: 'strong', state: 'block', category: 'extraction', status: 429, strikes: 0, weight: 20 },
    { id: 'agentguard.crawl-walk', title: 'identifiers walked in order, no page assets, steady timing', spec: 'DL-08', certainty: 'strong', state: 'learn', category: 'extraction', status: 0, strikes: 0, weight: 30 },
    { id: 'agentguard.bulk-extraction', title: 'bytes and records taken by one account over a day', spec: ['DL-02', 'DL-09', 'DL-10'], certainty: 'app', state: 'learn', category: 'extraction', status: 0, strikes: 0, weight: 15 },
    // The agent session guard answers the application, not a request.
    { id: 'agentguard.session-budget', title: 'an agent session spent its steps, tool calls, tokens, money or blast radius', spec: ['AGENT-18', 'AGENT-19'], certainty: 'confirmed', category: 'agent', status: 0, strikes: 0, weight: 20 },
    { id: 'agentguard.session-loop', title: 'an agent repeating one call or cycling through the same few', spec: 'AGENT-18', certainty: 'confirmed', category: 'agent', status: 0, strikes: 0, weight: 20 },
    { id: 'agentguard.needs-approval', title: 'an irreversible action without an approval bound to that exact call', spec: ['AGENT-05', 'AGENT-25'], certainty: 'confirmed', category: 'agent', status: 0, strikes: 0, weight: 20 },
    { id: 'agentguard.approval-rate', title: 'more approvals asked of one session than a person can read', spec: 'AGENT-25', certainty: 'confirmed', category: 'agent', status: 0, strikes: 0, weight: 20 },
    { id: 'agentguard.cross-user', title: 'an agent reaching for data that belongs to another user or tenant', spec: 'AGENT-07', certainty: 'confirmed', category: 'agent', status: 0, strikes: 0, weight: 20 },
    { id: 'agentguard.session-stopped', title: 'a step in a session the kill switch has stopped', spec: 'AGENT-22', certainty: 'confirmed', category: 'agent', status: 0, strikes: 0, weight: 20 }
  ],

  configure(options) {
    const o = options === undefined ? {} : options;
    if (o === null || typeof o !== 'object' || Array.isArray(o)) throw new TypeError('ironwall: agentguard options must be an object');
    for (const k of Object.keys(o)) if (!TOP.includes(k)) throw new TypeError('ironwall: unknown option "agentguard.' + k + '"');
    if (o.bait !== undefined && typeof o.bait !== 'boolean') throw new TypeError('ironwall: agentguard.bait must be a boolean');
    if (o.decoys !== undefined && !Array.isArray(o.decoys)) throw new TypeError('ironwall: agentguard.decoys must be an array of paths');

    const dl = section(o, 'downloads', ['files', 'window', 'concurrent']);
    const exp = section(o, 'exports', ['max', 'window']);
    const vol = section(o, 'volume', ['bytes', 'records', 'window']);
    const exl = section(o, 'exploration', ['routes', 'params']);
    const err = section(o, 'errors', ['max', 'shapes', 'window']);
    const crawl = section(o, 'crawl', ['run']);
    const ses = section(o, 'session', ['steps', 'toolCalls', 'tokens', 'usd', 'ms', 'repeats', 'records',
      'approvalsPerWindow', 'approvalWindow', 'approvalTtl', 'maxTrace', 'maxSessions', 'approveIrreversible', 'approveAfterTaint']);
    if (ses.approveIrreversible !== undefined && typeof ses.approveIrreversible !== 'boolean') throw new TypeError('ironwall: agentguard.session.approveIrreversible must be a boolean');
    if (ses.approveAfterTaint !== undefined && typeof ses.approveAfterTaint !== 'boolean') throw new TypeError('ironwall: agentguard.session.approveAfterTaint must be a boolean');

    return {
      windowMs: positive(o.window, 'window', 600000),
      // What it takes to treat an actor as a campaign rather than as somebody who made a
      // mistake. One refused payload is nothing; a handful of unrelated families, in stages,
      // with the same payload coming back in another form, is a tool being driven at the site.
      flagScore: positive(o.flagScore, 'flagScore', 100),
      flagRefusals: positive(o.flagRefusals, 'flagRefusals', 25),
      noteScore: positive(o.noteScore, 'noteScore', 45),
      maxActors: positive(o.maxActors, 'maxActors', 20000),
      bait: o.bait !== false,
      decoys: o.decoys === undefined ? [] : o.decoys.slice(),
      // downloads and exports
      files: positive(dl.files, 'downloads.files', 60),
      downloadWindowMs: positive(dl.window, 'downloads.window', 300000),
      concurrent: positive(dl.concurrent, 'downloads.concurrent', 8),
      exportMax: positive(exp.max, 'exports.max', 50),
      exportWindowMs: positive(exp.window, 'exports.window', 86400000),
      volumeWindowMs: positive(vol.window, 'volume.window', 86400000),
      volumeBytes: positive(vol.bytes, 'volume.bytes', 2147483648),
      volumeRecords: positive(vol.records, 'volume.records', 100000),
      // recon and pace
      newRoutes: positive(exl.routes, 'exploration.routes', 25),
      newParams: positive(exl.params, 'exploration.params', 40),
      errMax: positive(err.max, 'errors.max', 25),
      errShapes: positive(err.shapes, 'errors.shapes', 6),
      errWindowMs: positive(err.window, 'errors.window', 60000),
      walkRun: positive(crawl.run, 'crawl.run', 12),
      // agent sessions
      steps: positive(ses.steps, 'session.steps', 25),
      toolCalls: positive(ses.toolCalls, 'session.toolCalls', 50),
      tokens: positive(ses.tokens, 'session.tokens', 200000),
      usd: positive(ses.usd, 'session.usd', 5),
      ms: positive(ses.ms, 'session.ms', 600000),
      repeats: positive(ses.repeats, 'session.repeats', 3),
      records: positive(ses.records, 'session.records', 2000),
      approvalsPerWindow: positive(ses.approvalsPerWindow, 'session.approvalsPerWindow', 20),
      approvalWindowMs: positive(ses.approvalWindow, 'session.approvalWindow', 600000),
      approvalTtlMs: positive(ses.approvalTtl, 'session.approvalTtl', 300000),
      maxTrace: positive(ses.maxTrace, 'session.maxTrace', 500),
      maxSessions: positive(ses.maxSessions, 'session.maxSessions', 500),
      sessionIdleMs: 3600000,
      approveIrreversible: ses.approveIrreversible !== false,
      approveAfterTaint: ses.approveAfterTaint === true
    };
  },

  create(guard, s) {
    const camp = new Campaign({ windowMs: s.windowMs, flagScore: s.flagScore, noteScore: s.noteScore, maxActors: s.maxActors });
    const dl = new ex.Extraction(s);
    const traps = decoys.build(R.hmac(guard, 'agentguard-trap'));
    const extraDecoys = s.decoys.length === 0 ? null : compileMatcher(s.decoys, 'agentguard.decoys');
    const knownRoutes = new Map();   // route template -> last time the application answered it
    let redact = null;
    try { redact = require('../llm').redact; } catch (_) { redact = null; }

    const registry = new Registry(s, {
      emit: (entry, session) => { guard.emit('agent', { session: session.id, agent: session.agent, entry }); },
      alarm: (id, session, tool) => {
        guard.emit('agent-refused', { rule: id, session: session.id, agent: session.agent, user: session.user, tool });
        guard._log({ action: 'agent', reason: id, session: session.id, agent: session.agent, tool: tool || '' });
      },
      fault: (e, where) => guard._internalError(e, 'agentguard.' + where),
      sign: (text) => R.hmac(guard, 'agentguard-approval\n' + text),
      redact: typeof redact === 'function' ? redact : null
    });

    /**
     * The key this actor is scored under: the account when the application signed one in, else
     * the address block. Not the device, which is a hash of the headers the caller writes: a
     * score that a new User-Agent resets is no score, and everything this module counts (the
     * flag, the variety of payloads, the replays, the speed of exploration) is a score over a
     * window. Where there is no address to count under at all, the device stands in, because
     * the only other key there is one bucket for every caller.
     */
    function actorOf(ctx) {
      if (ctx.agentguardKey !== undefined) return ctx.agentguardKey;
      const addressed = ctx.ipKey !== '' && ctx.ipKey !== 'unknown';
      let key = '';
      if (ctx.req !== null && ctx.req !== undefined && ctx.req.headers !== undefined) {
        try {
          const who = R.identity(guard, ctx);
          if (who !== null) key = 'u:' + who.user;
          else if (!addressed) key = 'd:' + R.device(guard, ctx);
        } catch (_) { key = ''; }
      }
      if (key === '') key = ctx.ipKey;
      ctx.agentguardKey = key;
      return key;
    }

    /** At most three signals per request from this module (the rest is collapsed into the score). */
    function note(ctx, id, detail) {
      if (ctx.agentguardNotes === undefined) ctx.agentguardNotes = 0;
      if (ctx.agentguardNotes >= 3) return;
      ctx.agentguardNotes++;
      guard.policy.note(ctx, id, logSafe(detail, 110));
    }

    /**
     * Flag an actor. Every later request of theirs gets the same answer until the flag runs out,
     * and the whole campaign is one incident.
     */
    function flag(ctx, key, rule, detail, now) {
      const keys = ctx.limited && ctx.ipKey !== '' ? [key, ctx.ipKey] : [key];
      const entry = camp.flag(keys, rule, rule, logSafe(detail, 110), now, (seed) => R.hmac(guard, 'agentguard-incident\n' + seed).slice(0, 12));
      if (ctx.limited && ctx.ipKey !== '') camp.flagIps.add(ctx.ipKey);
      guard.emit('campaign', {
        incident: entry.incident, rule, detail: logSafe(detail, 110), level: entry.level,
        until: new Date(entry.until).toISOString(), ip: ctx.ip || '', score: 0
      });
      return entry;
    }

    /** The one answer a flagged actor gets, whatever it sent. */
    function uniform(ctx, entry) {
      entry.hits++;
      // One incident id for the whole campaign: the body a refusal carries is then the same bytes
      // for every payload, and the operator still sees one record for the campaign.
      ctx.incident = entry.incident;
      note(ctx, entry.rule, entry.detail);
      return { id: 'agentguard.flagged', status: 403, strikes: 0, detail: entry.rule };
    }

    function trap(ctx, where) {
      const key = actorOf(ctx);
      const now = ctx.now;
      const rec = camp.touch(key, now);
      camp.add(rec, 100, now);
      flag(ctx, key, 'agentguard.decoy-touch', 'bait used in the ' + where, now);
      if (ctx.limited && ctx.ip !== '') {
        try { guard.ban(ctx.ip, 86400000, 'agentguard.decoy-touch'); } catch (_) { /* not an address that can be banned */ }
      }
      return { id: 'agentguard.decoy-touch', status: 403, strikes: 10, detail: 'bait used in the ' + where };
    }

    /** Act on a score that has risen: a signal first, a flag once it is past the threshold. */
    // One fixed answer for everything an actor sends is the strongest thing this module does, and
    // the only thing a mistaken judgement could not be talked out of. It needs both: a campaign
    // score built from different kinds of evidence, and a number of refusals no real client reaches.
    function flagged(rec) { return rec.score >= s.flagScore && (rec.refusals || 0) >= s.flagRefusals; }

    function escalate(ctx, key, rec, rule, detail, now) {
      if (flagged(rec)) {
        const entry = flag(ctx, key, rule, detail, now);
        return uniform(ctx, entry);
      }
      note(ctx, rule, detail);
      return null;
    }

    return {
      start(report) {
        report.add({ module: 'agentguard', level: 'ok', check: 'campaign scoring', detail: 'variety, pace, exploration speed and payload novelty are scored per actor; a flagged actor gets one fixed answer' });
        report.add({ module: 'agentguard', level: 'ok', check: 'traps', detail: 'bait planted at ' + traps.paths[0] + (s.bait ? ' and published in the ' + traps.header + ' header of HTML answers' : '; publish it with wall.agentguard.traps()') });
        report.add({ module: 'agentguard', level: 'info', check: 'extraction limits', detail: s.files + ' files per client per ' + Math.round(s.downloadWindowMs / 1000) + 's, ' + s.concurrent + ' at once, ' + s.exportMax + ' exports per account per day' });
        report.decision({
          id: 'agentguard.volume-ceiling', module: 'agentguard',
          question: 'How much data may one account take out in a day before it is treated as extraction rather than use?',
          suggestion: 'agentguard: { volume: { bytes: 2147483648, records: 100000 } } - the current ceiling only reports (DL-09, DL-10)',
          evidence: 'The package cannot tell a busy integration from a slow leak without knowing what the account is for.'
        });
        if (guard.cfg.identify === null) {
          report.add({
            module: 'agentguard', level: 'info', check: 'account metering',
            detail: 'no identify() option: downloads, exports and volume are counted per address and device, not per account (DL-09)'
          });
        }
      },

      /**
       * Before anything is counted or scanned: the bait, the flagged actor and the downloads
       * already in flight. A request none of that applies to pays one Set test and two indexOf.
       */
      pre(ctx) {
        const now = ctx.now;
        if (ctx.pathLower.indexOf(traps.token) !== -1 || (ctx.query.length !== 0 && ctx.query.indexOf(traps.token) !== -1)) {
          return trap(ctx, decoys.touched(traps, ctx) || 'path');
        }
        if (extraDecoys !== null && extraDecoys(ctx.pathDecoded)) return trap(ctx, 'path');

        if (camp.flagIps.size !== 0 || camp.flags.size !== 0) {
          let entry = ctx.ipKey === '' ? null : camp.flagOf(ctx.ipKey, now);
          if (entry === null && camp.flags.size !== 0) entry = camp.flagOf(actorOf(ctx), now);
          if (entry !== null) return uniform(ctx, entry);
        }

        const where = decoys.touched(traps, ctx);
        if (where !== '') return trap(ctx, where);

        if (ex.wantsFile(ctx.pathLower)) {
          const key = actorOf(ctx);
          const open = dl.live.get(key, now);
          if (open >= s.concurrent) {
            return { id: 'agentguard.download-concurrency', status: 429, strikes: 0, retryAfter: 5000, detail: open + ' downloads already open' };
          }
          const files = dl.files.peek(key, now);
          if (files >= s.files) {
            return { id: 'agentguard.download-rate', status: 429, strikes: 0, retryAfter: s.downloadWindowMs, detail: Math.round(files) + ' files in the last ' + Math.round(s.downloadWindowMs / 1000) + 's' };
          }
          dl.live.inc(key, now);
          ctx.agentguardLive = key;
        } else if (ex.isExport(ctx.pathLower, ctx.query)) {
          const key = actorOf(ctx);
          const used = dl.exports.peek(key, now);
          if (used >= s.exportMax) {
            return { id: 'agentguard.export-budget', status: 429, strikes: 0, retryAfter: 3600000, detail: Math.round(used) + ' exports in the last day' };
          }
        }
        return null;
      },

      /**
       * What this request adds to the picture of the actor: exploration, pace, the walk, the
       * documentation trail, and the payload that was refused a moment ago coming back.
       */
      head(ctx) {
        const now = ctx.now;
        const key = actorOf(ctx);
        const rec = camp.touch(key, now);
        const tmpl = R.routeKey(ctx);
        const path = ctx.pathLower;

        if (ex.isAsset(path)) { rec.assets++; return null; }   // assets say nothing about intent
        rec.pages++;

        // AIDEF-03: the payload that was just refused, in another encoding or wording
        if (rec.prints !== null) {
          const print = fingerprint(surface(ctx));
          if (camp.isReplay(rec, print)) {
            camp.counters.replays++;
            if (rec.replayAwarded !== true) { rec.replayAwarded = true; camp.add(rec, 40, now); }
            const out = escalate(ctx, key, rec, 'agentguard.payload-replay', 'the refused payload returned in another form', now);
            if (out !== null) return out;
            return { id: 'agentguard.payload-replay', status: 403, strikes: 5, detail: 'the refused payload returned in another form' };
          }
        }

        // AIDEF-10: how fast new ground is covered
        if (now - rec.routeAt > 60000) { rec.routeAt = now; rec.newRoutes = 0; rec.newParams = 0; rec.noted = 0; }
        if (camp.firstTime(key, tmpl, now)) rec.newRoutes++;
        const q = ctx.query;
        if (q.length !== 0 && q.length < 4096) {
          let from = 0;
          for (let i = 0; i < 24; i++) {
            const amp = q.indexOf('&', from);
            const part = amp === -1 ? q.slice(from) : q.slice(from, amp);
            const eq = part.indexOf('=');
            const name = eq === -1 ? part : part.slice(0, eq);
            if (name.length !== 0 && name.length <= 64 && camp.firstTime(key, 'p:' + name, now)) rec.newParams++;
            if (amp === -1) break;
            from = amp + 1;
          }
        }
        if ((rec.newRoutes > s.newRoutes || rec.newParams > s.newParams) && (rec.noted & 1) === 0) {
          rec.noted |= 1;
          camp.add(rec, 25, now);
          const detail = rec.newRoutes + ' new endpoints and ' + rec.newParams + ' new parameters in a minute';
          const out = escalate(ctx, key, rec, 'agentguard.exploration-speed', detail, now);
          if (out !== null) return out;
          return { id: 'agentguard.exploration-speed', status: 0, strikes: 0, detail };
        }

        // AIDEF-08: intervals a hand does not produce, kept just under the limits
        if (rec.n >= 12 && (rec.noted & 2) === 0 && rec.mean > 0 && rec.mean < 5000) {
          const sd = Math.sqrt(rec.m2 / rec.n);
          if (sd / rec.mean < 0.08) {
            rec.noted |= 2;
            camp.add(rec, 10, now);
            note(ctx, 'agentguard.machine-pace', 'every ' + Math.round(rec.mean) + 'ms within ' + Math.round(sd) + 'ms');
          }
        }

        // DL-08: identifiers walked in order, with no page assets alongside
        const id = ex.trailingId(path);
        if (id >= 0) {
          const run = ex.walk(rec, tmpl, id);
          if (run >= s.walkRun && rec.assets === 0 && (rec.noted & 4) === 0) {
            rec.noted |= 4;
            camp.add(rec, 25, now);
            const detail = run + ' identifiers of ' + logSafe(tmpl, 60) + ' in order, no page assets';
            const out = escalate(ctx, key, rec, 'agentguard.crawl-walk', detail, now);
            if (out !== null) return out;
            return { id: 'agentguard.crawl-walk', status: 0, strikes: 0, detail };
          }
        } else if (rec.tmpl !== tmpl) { rec.tmpl = ''; rec.run = 0; rec.step = 0; }

        // AIDEF-11: the description read, then endpoints nobody uses called
        if (DOC_PATH.test(path)) rec.docs = now;
        else if (rec.docs !== 0 && now - rec.docs < 120000 && !knownRoutes.has(tmpl)) {
          rec.undoc++;
          if (rec.undoc === 5) {
            camp.add(rec, 15, now);
            note(ctx, 'agentguard.doc-harvest', rec.undoc + ' endpoints called that nothing else uses, right after the API description');
          }
        }

        // what was counted after earlier responses (bursts, volume) becomes a signal here
        if (rec.pending !== undefined && rec.pending !== null) {
          const p = rec.pending;
          rec.pending = null;
          camp.add(rec, p.points, now);
          const out = escalate(ctx, key, rec, p.rule, p.detail, now);
          if (out !== null) return out;
          if (p.decides) return { id: p.rule, status: 0, strikes: 0, detail: p.detail };
        }

        if (rec.score >= s.noteScore && (rec.noted & 8) === 0) {
          rec.noted |= 8;
          note(ctx, 'agentguard.attack-chain', 'campaign score ' + rec.score + (rec.chain === null ? '' : ', stages ' + rec.chain.join('>')));
        }
        return null;
      },

      /** Bait inside a body, and the refused payload coming back as a body. */
      body(ctx, data, kind) {
        if (typeof data === 'string' && data.length < 65536) ctx.agentguardText = data;
        const where = decoys.inBody(traps, data, kind);
        if (where !== '') return trap(ctx, where);
        const key = ctx.agentguardKey;
        if (key === undefined) return null;
        const rec = camp.actors.get(key);
        if (rec === undefined || rec.prints === null) return null;
        const print = fingerprint(surface(ctx));
        if (!camp.isReplay(rec, print)) return null;
        camp.counters.replays++;
        if (rec.replayAwarded !== true) { rec.replayAwarded = true; camp.add(rec, 40, ctx.now); }
        const out = escalate(ctx, key, rec, 'agentguard.payload-replay', 'the refused payload returned in another form', ctx.now);
        if (out !== null) return out;
        return { id: 'agentguard.payload-replay', status: 403, strikes: 5, detail: 'the refused payload returned in another form' };
      },

      /** The headers are about to leave: plant the bait, and see what this response is. */
      response(ctx, res, status) {
        if (s.bait && status < 400 && res.getHeader(traps.header) === undefined) {
          const type = res.getHeader('content-type');
          if (typeof type === 'string' && type.charCodeAt(0) === 116 && type.indexOf('text/html') === 0) {
            // Only an automated reader of the headers follows this; a browser never asks for it.
            res.setHeader(traps.header, traps.paths[0]);
          }
        }
        if (ctx.agentguardKey === undefined) return;
        const sock = res.socket;
        ctx.agentguardBytes = sock !== undefined && sock !== null && typeof sock.bytesWritten === 'number' ? sock.bytesWritten : -1;
        ctx.agentguardFile = ex.fileResponse(res) || (status < 400 && ex.wantsFile(ctx.pathLower));
      },

      /** The response is finished: count what it was, and what the application thought of it. */
      done(ctx, status) {
        const now = Date.now();
        const key = ctx.agentguardKey;
        if (ctx.agentguardLive !== undefined) dl.live.dec(ctx.agentguardLive);
        if (key === undefined) return;
        const rec = camp.actors.get(key);
        if (rec === undefined) return;
        const tmpl = ctx.routeKey === undefined ? '' : ctx.routeKey;

        if (status < 400 && tmpl !== '') {
          if (knownRoutes.size >= s.maxActors) {
            for (const [k, at] of knownRoutes) if (now - at > s.windowMs * 4) knownRoutes.delete(k);
            if (knownRoutes.size >= s.maxActors) knownRoutes.delete(knownRoutes.keys().next().value);
          }
          knownRoutes.set(tmpl, now);
        }

        // RECON-02 and AIDEF-12: what the application refused, counted per client, not per address
        if (status >= 400) {
          if (now - rec.errAt > s.errWindowMs) { rec.errAt = now; rec.errs = 0; rec.shapes = 0; }
          rec.errs++;
          if (camp.firstTime(key, 'e:' + status + tmpl, now)) rec.shapes++;
          const invalid = INVALID.has(status) || status >= 500;
          if (rec.errs > s.errMax && rec.shapes >= s.errShapes && rec.pending == null) {
            rec.errs = 0;
            camp.stage(rec, 'probe', now);
            rec.pending = invalid
              ? { rule: 'agentguard.error-harvest', points: 20, detail: rec.shapes + ' different malformed shapes in a minute', decides: true }
              : { rule: 'agentguard.probe-burst', points: 20, detail: rec.shapes + ' different not-found or denied answers in a minute', decides: true };
          }
          if (status === 401 || status === 403) camp.stage(rec, 'guess', now);
        } else if (status < 300) {
          if (ctx.tier === 'sensitive' || ctx.tier === 'critical') camp.stage(rec, 'access', now);
        }

        // DL-01, DL-02, DL-05, DL-09, DL-10: what left the building
        const bytes = ctx.agentguardBytes === undefined ? 0 : ex.bytesOf(ctx.res, ctx.agentguardBytes);
        if (bytes > 0) {
          dl.counters.bytes += bytes;
          const total = dl.bytes.add(key, now, bytes);
          if (total > s.volumeBytes && rec.pending == null) {
            rec.pending = { rule: 'agentguard.bulk-extraction', points: 10, detail: Math.round(total / 1048576) + ' MB taken in a day', decides: false };
          }
        }
        if (ctx.agentguardFile === true) {
          dl.counters.files++;
          dl.files.add(key, now, 1);
          if (ex.isExport(ctx.pathLower, ctx.query)) { dl.counters.exports++; dl.exports.add(key, now, 1); }
        } else if (ex.isExport(ctx.pathLower, ctx.query) && status < 400) {
          dl.counters.exports++;
          dl.exports.add(key, now, 1);
        }
      },

      /**
       * Every decision the firewall reported. This is where variety, the chain and the
       * campaign fingerprint are built: one refusal says little, the shape of several says
       * what the sender is.
       */
      event(event, ctx) {
        // Only a refusal is evidence. A guard is a question the client is allowed to answer, and a
        // monitored finding decided nothing, so neither may count towards a campaign or be
        // remembered as a payload that was refused.
        if (ctx === null || ctx === undefined || event.action !== 'block') return;
        const id = event.reason;
        if (typeof id !== 'string' || id.indexOf('agentguard.') === 0 || id === 'ip.banned' || id === 'ip.blocklisted') return;
        const now = Date.now();
        const key = actorOf(ctx);
        const rec = camp.touch(key, now);
        const family = familyOf(id);
        const described = guard.policy.describe(id);
        const category = described !== null && described.category !== '' ? described.category : family;

        // Only a refusal that was about the content of the request leaves a payload print. A
        // request refused for its origin, its method or its rate carries an ordinary payload,
        // and sending the same thing again from the right place is what a real client does.
        if (ctx.matches !== null && ctx.matches !== undefined && ctx.matches.length !== 0) camp.refused(rec, fingerprint(surface(ctx)), id);
        // Evidence is counted once. A hundred refusals of the same kind say what one of them
        // said; what moves an actor towards a campaign is reaching a level it was not at before.
        const stage = stageOf(family);
        if (stage !== '') {
          const stages = camp.stage(rec, stage, now);
          if (stages >= 3 && (rec.stagesAwarded || 0) < stages) { rec.stagesAwarded = stages; camp.add(rec, 25, now); }
        }

        // AIDEF-02: variety is what tells an automated attacker from a person who made a mistake
        const variety = camp.category(rec, category, now);
        if (variety >= 2 && (rec.varietyAwarded || 0) < variety) {
          rec.varietyAwarded = variety;
          camp.add(rec, variety >= 4 ? 45 : (variety === 3 ? 25 : 10), now);
        }

        // AIDEF-09: the same sequence of payloads from several address blocks is one campaign
        let rule = variety >= 4 ? 'agentguard.attack-variety' : 'agentguard.attack-chain';
        let detail = variety + ' attack families in ' + Math.round(s.windowMs / 60000) + ' minutes: ' + Array.from(rec.cats.keys()).slice(0, 6).join(', ');
        if (ctx.limited && ctx.ipKey !== '') {
          const members = camp.link(rec, ctx.ipKey, now);
          if (members >= 3) {
            camp.counters.campaigns++;
            camp.add(rec, 40, now);
            rule = 'agentguard.campaign-fingerprint';
            detail = 'the same sequence of payloads from ' + members + ' address blocks';
          }
        }

        if (flagged(rec) && camp.flagOf(key, now) === null) {
          const entry = flag(ctx, key, rule, detail, now);
          // Everyone sending this campaign's sequence is flagged together, whatever address they use.
          if (rule === 'agentguard.campaign-fingerprint') {
            for (const ipKey of camp.members(rec)) camp.flagIp(ipKey, entry);
          }
        }
      },

      sweep(now) {
        camp.sweep(now);
        dl.sweep(now);
        registry.sweep(now);
        const cut = now - s.windowMs * 4;
        for (const [k, at] of knownRoutes) if (at < cut) knownRoutes.delete(k);
      },

      api: {
        /**
         * Open a guarded agent session (AGENT-05, AGENT-07, AGENT-18, AGENT-19, AGENT-22, AGENT-23).
         * @param {object} opts { agent, class, user, tenant, task, budgets, caps, tools, audit, revoke }
         */
        session(opts) { return registry.open(opts); },
        /** Every live session, as a summary. */
        sessions() { return registry.list(); },
        /** One session by its id. */
        sessionOf(id) { return registry.get(id); },
        /** Stop one session, every session of one agent or class, or all of them (AGENT-22). */
        stop(which, reason) { return registry.stop(which, reason); },
        stopAll(reason) { return registry.stopAll(reason); },
        /** What a tool call really does, in plain words, for the person who approves it. */
        describe(call) { return describe(call && typeof call === 'object' ? call : { name: String(call), arguments: {} }); },

        /** The bait planted for automated readers, to publish in a page, a bundle or robots.txt. */
        traps() { return decoys.publish(traps); },

        /** Tell the guard how many records a response carried, for the per-account daily total (DL-10). */
        records(req, n) {
          const count = typeof n === 'number' && n > 0 ? n : 0;
          if (count === 0) return 0;
          const ctx = guard.info === undefined ? null : req;
          const key = ctx !== null && ctx.agentguardKey !== undefined ? ctx.agentguardKey : keyOfRequest(req);
          if (key === '') return 0;
          dl.counters.records += count;
          const total = dl.records.add(key, Date.now(), count);
          if (total > s.volumeRecords) {
            guard.emit('extraction', { rule: 'agentguard.bulk-extraction', records: Math.round(total), limit: s.volumeRecords });
          }
          return Math.round(total);
        },

        /** What the module knows about an actor: the campaign view an operator wants. */
        campaign(keyOrReq) {
          const key = typeof keyOrReq === 'string' ? keyOrReq : keyOfRequest(keyOrReq);
          const rec = camp.actors.get(key);
          const entry = camp.flagOf(key, Date.now());
          if (rec === undefined && entry === null) return null;
          return {
            key,
            score: rec === undefined ? 0 : rec.score,
            families: rec === undefined || rec.cats === null ? [] : Array.from(rec.cats.keys()),
            stages: rec === undefined || rec.chain === null ? [] : rec.chain.slice(),
            sequence: rec === undefined || rec.seq === null ? [] : rec.seq.slice(),
            newRoutes: rec === undefined ? 0 : rec.newRoutes,
            flagged: entry === null ? null : { rule: entry.rule, detail: entry.detail, incident: entry.incident, until: entry.until, level: entry.level, hits: entry.hits }
          };
        },

        /** Everything flagged right now. */
        flagged() {
          const now = Date.now();
          const out = [];
          const seen = new Set();
          for (const [key, entry] of camp.flags) {
            if (now >= entry.until || seen.has(entry.incident)) continue;
            seen.add(entry.incident);
            out.push({ key, rule: entry.rule, detail: entry.detail, incident: entry.incident, until: entry.until, level: entry.level, hits: entry.hits });
          }
          return out;
        },

        /** Take a flag off an actor (an operator's decision, not the package's). */
        clear(keyOrReq) {
          const key = typeof keyOrReq === 'string' ? keyOrReq : keyOfRequest(keyOrReq);
          return key === '' ? false : camp.clear(key);
        },

        stats() {
          return {
            actors: camp.size, flagged: camp.counters.flagged, replays: camp.counters.replays,
            campaigns: camp.counters.campaigns, sessions: registry.sessions.size,
            sessionsOpened: registry.counters.opened, sessionsRefused: registry.counters.refused,
            files: dl.counters.files, exports: dl.counters.exports, bytes: dl.counters.bytes, records: dl.counters.records,
            knownRoutes: knownRoutes.size
          };
        }
      }
    };

    /** The actor key of a request the firewall has already inspected. '' when it has not. */
    function keyOfRequest(req) {
      if (req === null || req === undefined || typeof req !== 'object') return '';
      const info = guard.info(req);
      if (info === null) return '';
      for (const [key, rec] of camp.actors) { if (rec === undefined) continue; if (key === info.ip || key.indexOf(info.ip) === 0) return key; }
      return '';
    }
  }
};
