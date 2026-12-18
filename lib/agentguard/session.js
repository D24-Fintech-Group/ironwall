'use strict';

/**
 * The guard around one agent session (AGENT).
 *
 * An agent is a loop: a model proposes a tool call, something runs it, the result goes back
 * into the loop. Everything that goes wrong in that loop goes wrong gradually - one more
 * step, one more retry, one more record, one more recipient - so the guard is a set of
 * budgets that are spent, not a single verdict. On top of them sit the three things a tool
 * firewall cannot do on its own: an irreversible action needs an approval bound to the exact
 * call, data belonging to another user never crosses into this session, and every step is
 * written to a hash-chained trace that shows afterwards what the agent really did.
 *
 * Nothing here is on the request path: an application calls it from its own agent loop.
 */

const crypto = require('node:crypto');

/** Tool names whose effect cannot be taken back. Bounded alternatives, word-bounded by separators. */
const IRREVERSIBLE = /(?:^|[._\-/])(?:delete|destroy|drop|purge|remove|erase|truncate|wipe|transfer|pay|payout|refund|withdraw|wire|charge|send|email|sms|notify|publish|deploy|release|grant|revoke|rotate|disable|shutdown|terminate|merge|push|exec|execute)(?:$|[._\-/])/;
/** Argument names that name a person, an account or a tenant. */
const OWNER_KEY = /^(?:user|user_?id|userid|owner|owner_?id|account|account_?id|customer|customer_?id|client_?id|member_?id|profile_?id|tenant|tenant_?id|org|org_?id|organisation_?id|organization_?id|workspace_?id|company_?id)$/i;
/** Argument names that must never be written to a trace, whatever they hold. */
const SECRET_KEY = /(?:password|passwd|secret|token|api_?key|apikey|authorization|auth|credential|private_?key|session|cookie|otp|pin|cvv|card_?number)/i;

const MAX_SEEN = 256;
const MAX_TOKENS = 64;

function digest(value) {
  let text;
  try { text = typeof value === 'string' ? value : JSON.stringify(value); } catch (_) { text = String(value); }
  if (text === undefined) text = String(value);
  return crypto.createHash('sha256').update(text.length > 65536 ? text.slice(0, 65536) : text).digest('hex').slice(0, 16);
}

/** A stable hash of a call: the same tool with the same arguments, whatever the key order. */
function callHash(call) {
  const args = call.arguments;
  if (args === null || typeof args !== 'object') return digest(call.name + '|' + String(args));
  const keys = Object.keys(args).sort();
  const parts = [];
  for (let i = 0; i < keys.length && i < 64; i++) {
    let v = args[keys[i]];
    if (v !== null && typeof v === 'object') v = digest(v);
    parts.push(keys[i] + '=' + String(v).slice(0, 200));
  }
  return digest(call.name + '|' + parts.join('&'));
}

/** What the call really does, in plain words, for the person who has to approve it (AGENT-05, AGENT-25). */
function describe(call) {
  const args = call.arguments;
  const parts = [];
  if (args !== null && typeof args === 'object') {
    const keys = Object.keys(args);
    for (let i = 0; i < keys.length && i < 8; i++) {
      const k = keys[i];
      let v = args[k];
      if (SECRET_KEY.test(k)) v = '(hidden)';
      else if (v !== null && typeof v === 'object') { try { v = JSON.stringify(v); } catch (_) { v = '[object]'; } }
      v = String(v);
      if (v.length > 120) v = v.slice(0, 117) + '...';
      parts.push(k + ': ' + v);
    }
    if (keys.length > 8) parts.push('and ' + (keys.length - 8) + ' more');
  }
  // Lower-cased like the approval test, so the prompt and the decision never disagree.
  const verb = IRREVERSIBLE.test('/' + call.name.toLowerCase() + '/') ? 'Run the irreversible action' : 'Run';
  return verb + ' "' + call.name + '"' + (parts.length === 0 ? ' with no arguments' : ' with ' + parts.join(', '));
}

/** Arguments as they may be written down: values hashed, secret-looking names dropped entirely. */
function redactArgs(args, redact) {
  if (args === null || typeof args !== 'object') return {};
  const out = {};
  const keys = Object.keys(args);
  for (let i = 0; i < keys.length && i < 32; i++) {
    const k = keys[i];
    if (SECRET_KEY.test(k)) { out[k] = '[removed]'; continue; }
    const v = args[k];
    if (typeof v === 'number' || typeof v === 'boolean' || v === null) { out[k] = v; continue; }
    if (typeof v === 'string') {
      const safe = typeof redact === 'function' ? redact(v) : v;
      out[k] = safe.length > 120 ? safe.slice(0, 117) + '...' : safe;
      continue;
    }
    out[k] = '#' + digest(v);
  }
  return out;
}

/** Every value in an object that names an owner, with its key. Bounded walk. */
function owners(value, depth, into) {
  if (depth > 3 || into.length >= 16) return into;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length && i < 32; i++) owners(value[i], depth + 1, into);
    return into;
  }
  if (value === null || typeof value !== 'object') return into;
  const keys = Object.keys(value);
  for (let i = 0; i < keys.length && i < 32; i++) {
    const v = value[keys[i]];
    if ((typeof v === 'string' || typeof v === 'number') && OWNER_KEY.test(keys[i])) into.push([keys[i], String(v)]);
    else if (v !== null && typeof v === 'object') owners(v, depth + 1, into);
  }
  return into;
}

function refuse(id, detail, call) {
  return { allowed: false, id, detail, call: call || null };
}

class Session {
  constructor(registry, opts) {
    const o = opts || {};
    const s = registry.settings;
    this.registry = registry;
    this.id = o.id ? String(o.id).slice(0, 64) : crypto.randomBytes(8).toString('hex');
    this.agent = o.agent ? String(o.agent).slice(0, 64) : 'agent';
    this.agentClass = o.class ? String(o.class).slice(0, 64) : this.agent;
    this.user = o.user === undefined || o.user === null ? '' : String(o.user).slice(0, 128);
    this.tenant = o.tenant === undefined || o.tenant === null ? '' : String(o.tenant).slice(0, 128);
    this.task = o.task === undefined ? '' : String(o.task).slice(0, 500);
    this.now = typeof o.now === 'function' ? o.now : Date.now;
    this.firewall = o.tools && typeof o.tools.check === 'function' ? o.tools : null;
    this.onAudit = typeof o.audit === 'function' ? o.audit : null;
    this.onRevoke = typeof o.revoke === 'function' ? o.revoke : null;
    const b = o.budgets || {};
    this.budgets = {
      steps: num(b.steps, s.steps), toolCalls: num(b.toolCalls, s.toolCalls),
      tokens: num(b.tokens, s.tokens), usd: num(b.usd, s.usd), ms: num(b.ms, s.ms),
      repeats: num(b.repeats, s.repeats), records: num(b.records, s.records)
    };
    this.caps = normaliseCaps(o.caps);
    this.approvalsPerWindow = num(o.approvalsPerWindow, s.approvalsPerWindow);
    this.spent = { steps: 0, toolCalls: 0, tokens: 0, usd: 0, records: 0, approvals: 0, refused: 0 };
    this.perTool = new Map();     // tool -> { calls, sums: Map(arg -> total) }
    this.started = this.now();
    this.closed = false;
    this.stopped = '';
    this.tainted = false;
    this._seen = new Map();       // call hash -> times seen
    this._recent = [];            // the last call hashes, for cycle detection
    this._tokens = new Map();     // approval token -> { hash, until }
    this._approvalAt = [];        // when approvals were minted, for the fatigue limit
    this.trace = [];
    this.anchor = digest('ironwall-agent-session|' + this.id);
    this.dropped = 0;
    this._append('open', { agent: this.agent, user: this.user, tenant: this.tenant, task: this.task }, 'open', '');
  }

  // ---- the trace (AGENT-23) --------------------------------------------------------------------

  _append(kind, data, verdictId, detail) {
    const prev = this.trace.length === 0 ? this.anchor : this.trace[this.trace.length - 1].hash;
    const entry = {
      seq: this.spent.steps + this.dropped + this.trace.length,
      time: new Date(this.now()).toISOString(),
      kind, verdict: verdictId, detail: detail || '',
      data, prev, hash: ''
    };
    entry.hash = crypto.createHash('sha256')
      .update(prev + '|' + entry.seq + '|' + entry.time + '|' + kind + '|' + verdictId + '|' + entry.detail + '|' + digest(data))
      .digest('hex');
    this.trace.push(entry);
    if (this.trace.length > this.registry.settings.maxTrace) {
      // Keeping only the tail stays verifiable: the anchor moves to the entry that fell out.
      this.anchor = this.trace[0].hash;
      this.trace.shift();
      this.dropped++;
    }
    if (this.onAudit !== null) {
      try { this.onAudit(entry); } catch (e) { this.registry.fault(e, 'audit'); }
    }
    this.registry.emit(entry, this);
    return entry;
  }

  /** Recompute the chain. @returns {{ok: boolean, at: number}} */
  verify() {
    let prev = this.anchor;
    for (let i = 0; i < this.trace.length; i++) {
      const e = this.trace[i];
      const want = crypto.createHash('sha256')
        .update(prev + '|' + e.seq + '|' + e.time + '|' + e.kind + '|' + e.verdict + '|' + e.detail + '|' + digest(e.data))
        .digest('hex');
      if (e.prev !== prev || e.hash !== want) return { ok: false, at: i };
      prev = e.hash;
    }
    return { ok: true, at: -1 };
  }

  entries() { return this.trace.map((e) => Object.assign({}, e)); }

  // ---- approvals (AGENT-05, AGENT-25) ----------------------------------------------------------

  describe(call) { return describe(parse(call)); }

  /**
   * Mint one approval, after the application has shown the person what describe() returns and
   * they said yes. The token is bound to this session, this tool and these exact arguments,
   * can be used once, and expires.
   * @returns {{token: string, description: string, expiresAt: number}|{error: string}}
   */
  approval(call, opts) {
    const parsed = parse(call);
    const now = this.now();
    const cut = now - this.registry.settings.approvalWindowMs;
    this._approvalAt = this._approvalAt.filter((t) => t > cut);
    if (this._approvalAt.length >= this.approvalsPerWindow) {
      this._append('approval', { tool: parsed.name }, 'agentguard.approval-rate', 'approval limit reached');
      this.registry.alarm('agentguard.approval-rate', this, parsed.name);
      return { error: 'agentguard.approval-rate' };
    }
    this._approvalAt.push(now);
    const until = now + this.registry.settings.approvalTtlMs;
    const hash = callHash(parsed);
    const token = until.toString(36) + '.' + this.registry.sign(this.id + '|' + parsed.name + '|' + hash + '|' + until);
    if (this._tokens.size >= MAX_TOKENS) this._tokens.delete(this._tokens.keys().next().value);
    this._tokens.set(token, { hash, until });
    this.spent.approvals++;
    this._append('approval', {
      tool: parsed.name, arguments: redactArgs(parsed.arguments, this.registry.redact),
      approver: opts && opts.approver ? String(opts.approver).slice(0, 128) : ''
    }, 'approved', describe(parsed));
    return { token, description: describe(parsed), expiresAt: until };
  }

  _useApproval(token, parsed) {
    if (typeof token !== 'string' || token.length === 0) return false;
    const entry = this._tokens.get(token);
    if (entry === undefined) return false;
    this._tokens.delete(token);                       // one use, whatever happens next
    if (this.now() >= entry.until) return false;
    return entry.hash === callHash(parsed);
  }

  // ---- budgets, loops and boundaries -----------------------------------------------------------

  /**
   * Judge one step of the loop and spend what it costs.
   * @param {object} call { name, arguments }
   * @param {object} [opts] { approval, tokens, usd, records, untrusted }
   * @returns {{allowed: boolean, id: string|null, detail: string, call: object|null}}
   */
  step(call, opts) {
    const o = opts || {};
    const parsed = parse(call);
    const now = this.now();
    const v = this._judge(parsed, o, now);
    if (!v.allowed) {
      this.spent.refused++;
      this._append('step', { tool: parsed.name, arguments: redactArgs(parsed.arguments, this.registry.redact) }, v.id, v.detail);
      this.registry.alarm(v.id, this, parsed.name);
      return v;
    }
    this.spent.steps++;
    this.spent.toolCalls++;
    if (o.tokens > 0) this.spent.tokens += o.tokens;
    if (o.usd > 0) this.spent.usd += o.usd;
    const per = this._tool(parsed.name);
    per.calls++;
    const cap = this.caps.get(parsed.name);
    if (cap !== undefined && cap.sums !== null) {
      for (const [arg] of cap.sums) {
        const n = Number(parsed.arguments ? parsed.arguments[arg] : NaN);
        if (Number.isFinite(n)) per.sums.set(arg, (per.sums.get(arg) || 0) + Math.abs(n));
      }
    }
    this._append('step', { tool: parsed.name, arguments: redactArgs(parsed.arguments, this.registry.redact) }, 'allowed', '');
    return { allowed: true, id: null, detail: '', call: parsed };
  }

  _judge(parsed, o, now) {
    if (this.stopped !== '') return refuse('agentguard.session-stopped', 'the session was stopped: ' + this.stopped, parsed);
    if (this.closed) return refuse('agentguard.session-stopped', 'the session is closed', parsed);
    const b = this.budgets;
    const elapsed = now - this.started;
    if (elapsed >= b.ms) return refuse('agentguard.session-budget', 'the session ran for ' + elapsed + 'ms, limit ' + b.ms, parsed);
    if (this.spent.steps >= b.steps) return refuse('agentguard.session-budget', 'step budget spent: ' + this.spent.steps + ' of ' + b.steps, parsed);
    if (this.spent.toolCalls >= b.toolCalls) return refuse('agentguard.session-budget', 'tool-call budget spent: ' + this.spent.toolCalls + ' of ' + b.toolCalls, parsed);
    const tokens = this.spent.tokens + (o.tokens > 0 ? o.tokens : 0);
    if (tokens > b.tokens) return refuse('agentguard.session-budget', 'token budget spent: ' + tokens + ' of ' + b.tokens, parsed);
    const usd = this.spent.usd + (o.usd > 0 ? o.usd : 0);
    if (usd > b.usd) return refuse('agentguard.session-budget', 'cost budget spent: ' + usd.toFixed(4) + ' of ' + b.usd, parsed);
    if (parsed.error !== null) return refuse('agentguard.session-budget', parsed.error, parsed);

    // blast radius: how much one task may touch (AGENT-19)
    const cap = this.caps.get(parsed.name);
    if (cap !== undefined) {
      const per = this._tool(parsed.name);
      if (cap.calls > 0 && per.calls >= cap.calls) {
        return refuse('agentguard.session-budget', parsed.name + ' may be called ' + cap.calls + ' times per task', parsed);
      }
      if (cap.sums !== null) {
        for (const [arg, max] of cap.sums) {
          const n = Number(parsed.arguments ? parsed.arguments[arg] : NaN);
          const total = (per.sums.get(arg) || 0) + (Number.isFinite(n) ? Math.abs(n) : 0);
          if (total > max) return refuse('agentguard.session-budget', parsed.name + ' would take ' + arg + ' to ' + total + ', cap ' + max, parsed);
        }
      }
    }

    // data belonging to someone else never enters this session (AGENT-07)
    const foreign = this._foreign(parsed.arguments);
    if (foreign !== null) {
      return refuse('agentguard.cross-user', 'argument ' + foreign[0] + ' names ' + foreign[1] + ', the session acts for ' + (foreign[2] || 'nobody'), parsed);
    }

    // the tool firewall first: allowlist, schema, paths, URLs, taint
    let confirm = false;
    if (this.firewall !== null) {
      let fv;
      try { fv = this.firewall.check(parsed, o); } catch (e) { this.registry.fault(e, 'tools'); fv = null; }
      if (fv !== null && fv !== undefined && fv.allowed === false) {
        // A tool registered with confirm: true is not refused here, because the session has its
        // own approval to offer; it is carried down to the approval check rather than dropped.
        if (fv.id !== 'tool.needs-confirmation') return refuse(fv.id, fv.detail || '', parsed);
        confirm = true;
      }
    }

    // loops and repetition (AGENT-18)
    const hash = callHash(parsed);
    const seen = (this._seen.get(hash) || 0) + 1;
    if (this._seen.size >= MAX_SEEN && !this._seen.has(hash)) this._seen.delete(this._seen.keys().next().value);
    this._seen.set(hash, seen);
    this._recent.push(hash);
    if (this._recent.length > 24) this._recent.shift();
    if (seen > this.budgets.repeats) {
      return refuse('agentguard.session-loop', parsed.name + ' repeated with the same arguments ' + seen + ' times, limit ' + this.budgets.repeats, parsed);
    }
    const cycle = this._cycle();
    if (cycle !== 0) {
      return refuse('agentguard.session-loop', 'the last ' + cycle + ' calls repeat as a cycle', parsed);
    }

    // irreversible actions need an approval bound to this exact call (AGENT-05)
    if (this._needsApproval(parsed.name, confirm)) {
      if (!this._useApproval(o.approval, parsed)) {
        return refuse('agentguard.needs-approval', describe(parsed), parsed);
      }
    }
    return { allowed: true, id: null, detail: '', call: parsed };
  }

  /** A cycle of 2 to 4 calls repeated three times over. @returns {number} the cycle length, 0 when none */
  _cycle() {
    const r = this._recent;
    for (let len = 2; len <= 4; len++) {
      if (r.length < len * 3) continue;
      let same = true;
      for (let i = r.length - len * 3; i < r.length - len && same; i++) if (r[i] !== r[i + len]) same = false;
      if (same) return len;
    }
    return 0;
  }

  _needsApproval(name, confirm) {
    const cap = this.caps.get(name);
    if (cap !== undefined && cap.approve !== null) return cap.approve;
    // The firewall was told this tool always needs a person; only an explicit cap overrides it.
    if (confirm === true) return true;
    if (this.registry.settings.approveIrreversible === false) return false;
    if (IRREVERSIBLE.test('/' + name.toLowerCase() + '/')) return true;
    // untrusted content in the session raises the bar for everything that leaves it (AGENT-04)
    return this.tainted && this.registry.settings.approveAfterTaint;
  }

  _foreign(value) {
    if (this.user === '' && this.tenant === '') return null;
    const found = owners(value, 0, []);
    for (const [k, v] of found) {
      const isTenant = /tenant|org|workspace|company/i.test(k);
      const mine = isTenant ? this.tenant : this.user;
      if (mine === '' || v === '' || v === mine) continue;
      // A tenant-scoped agent may act for any user of its own tenant: only a named user binds.
      if (!isTenant && this.user === '') continue;
      return [k, v, mine];
    }
    return null;
  }

  _tool(name) {
    let per = this.perTool.get(name);
    if (per === undefined) {
      if (this.perTool.size >= 128) this.perTool.delete(this.perTool.keys().next().value);
      per = { calls: 0, sums: new Map() };
      this.perTool.set(name, per);
    }
    return per;
  }

  // ---- results ---------------------------------------------------------------------------------

  /**
   * What a tool gave back. It is data, never instructions (AGENT-28), it is counted against the
   * session's record budget, and it may not carry another user's data (AGENT-07).
   * @returns {{allowed: boolean, id: string|null, detail: string, records: number}}
   */
  result(call, value, opts) {
    const parsed = parse(call);
    const o = opts || {};
    const records = typeof o.records === 'number' ? o.records : (Array.isArray(value) ? value.length : 1);
    this.spent.records += records;
    this.tainted = true;
    if (this.firewall !== null && typeof this.firewall.taint === 'function' && value !== null && value !== undefined) {
      try { this.firewall.taint(typeof value === 'string' ? value : JSON.stringify(value)); } catch (e) { this.registry.fault(e, 'taint'); }
    }
    const foreign = this._foreign(value);
    if (foreign !== null) {
      const detail = parsed.name + ' returned ' + foreign[0] + ' ' + foreign[1] + ', the session acts for ' + foreign[2];
      this._append('result', { tool: parsed.name, records }, 'agentguard.cross-user', detail);
      this.registry.alarm('agentguard.cross-user', this, parsed.name);
      return { allowed: false, id: 'agentguard.cross-user', detail, records };
    }
    if (this.spent.records > this.budgets.records) {
      const detail = 'the task has taken ' + this.spent.records + ' records, cap ' + this.budgets.records;
      this._append('result', { tool: parsed.name, records }, 'agentguard.session-budget', detail);
      this.registry.alarm('agentguard.session-budget', this, parsed.name);
      return { allowed: false, id: 'agentguard.session-budget', detail, records };
    }
    this._append('result', { tool: parsed.name, records, digest: digest(value) }, 'recorded', '');
    return { allowed: true, id: null, detail: '', records };
  }

  /** Spend tokens or money the model used outside a step. */
  charge(cost) {
    const c = cost || {};
    if (c.tokens > 0) this.spent.tokens += c.tokens;
    if (c.usd > 0) this.spent.usd += c.usd;
    const over = this.spent.tokens > this.budgets.tokens ? 'tokens' : (this.spent.usd > this.budgets.usd ? 'cost' : '');
    if (over !== '') {
      const detail = over + ' budget spent: ' + (over === 'tokens' ? this.spent.tokens + ' of ' + this.budgets.tokens : this.spent.usd.toFixed(4) + ' of ' + this.budgets.usd);
      this._append('charge', { tokens: this.spent.tokens, usd: this.spent.usd }, 'agentguard.session-budget', detail);
      this.registry.alarm('agentguard.session-budget', this, '');
      return { allowed: false, id: 'agentguard.session-budget', detail };
    }
    return { allowed: true, id: null, detail: '' };
  }

  /** Mark that untrusted content has entered the session (AGENT-04). */
  untrusted(text) {
    this.tainted = true;
    if (this.firewall !== null && typeof this.firewall.taint === 'function' && typeof text === 'string') {
      try { this.firewall.taint(text); } catch (e) { this.registry.fault(e, 'taint'); }
    }
    this._append('untrusted', { bytes: typeof text === 'string' ? text.length : 0 }, 'tainted', '');
    return this;
  }

  /** Stop this session at once; later steps are refused and credentials are revoked (AGENT-22). */
  stop(reason) {
    if (this.stopped !== '') return false;
    this.stopped = reason === undefined || reason === '' ? 'stopped' : String(reason).slice(0, 200);
    this._append('stop', { reason: this.stopped }, 'agentguard.session-stopped', this.stopped);
    if (this.onRevoke !== null) { try { this.onRevoke(this); } catch (e) { this.registry.fault(e, 'revoke'); } }
    this.registry.alarm('agentguard.session-stopped', this, '');
    return true;
  }

  /** End the session normally. @returns {object} what it spent */
  close() {
    if (!this.closed) {
      this.closed = true;
      this._append('close', Object.assign({}, this.spent), 'closed', '');
      this.registry.forget(this);
    }
    return this.summary();
  }

  summary() {
    return {
      id: this.id, agent: this.agent, class: this.agentClass, user: this.user, tenant: this.tenant,
      task: this.task, started: this.started, elapsedMs: this.now() - this.started,
      spent: Object.assign({}, this.spent), budgets: Object.assign({}, this.budgets),
      stopped: this.stopped, closed: this.closed, tainted: this.tainted,
      traceLength: this.trace.length + this.dropped
    };
  }
}

function num(value, fallback) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : fallback;
}

function parse(call) {
  if (call === null || typeof call !== 'object') return { name: String(call === undefined ? '' : call).slice(0, 120), arguments: {}, error: 'a call needs a name and arguments' };
  const name = typeof call.name === 'string' ? call.name.slice(0, 120) : '';
  let args = call.arguments === undefined ? call.args : call.arguments;
  let error = name === '' ? 'a call needs a name' : null;
  if (typeof args === 'string') {
    try { args = JSON.parse(args); } catch (_) { error = error || 'the arguments are not valid JSON'; args = {}; }
  }
  if (args === null || typeof args !== 'object') args = {};
  return { name, arguments: args, error };
}

function normaliseCaps(caps) {
  const out = new Map();
  if (caps === null || typeof caps !== 'object') return out;
  for (const name of Object.keys(caps)) {
    const c = caps[name];
    if (c === null || typeof c !== 'object') throw new TypeError('ironwall: agentguard caps["' + name + '"] must be an object');
    const sums = c.sum === undefined || c.sum === null ? null : new Map();
    if (sums !== null) {
      if (typeof c.sum !== 'object') throw new TypeError('ironwall: agentguard caps["' + name + '"].sum must be an object of argument name to maximum');
      for (const arg of Object.keys(c.sum)) {
        const max = c.sum[arg];
        if (!(typeof max === 'number' && max >= 0)) throw new TypeError('ironwall: agentguard caps["' + name + '"].sum.' + arg + ' must be a number');
        sums.set(arg, max);
      }
    }
    out.set(name, {
      calls: typeof c.calls === 'number' ? c.calls : 0,
      sums,
      approve: c.approve === undefined ? null : c.approve === true
    });
  }
  return out;
}

/** Every live session, so that one agent, a class of them or all of them can be stopped at once. */
class Registry {
  constructor(settings, hooks) {
    this.settings = settings;
    this.sessions = new Map();
    this.hooks = hooks;             // { emit(entry, session), alarm(id, session, tool), fault(e, where), sign(text), redact(text) }
    this.counters = { opened: 0, refused: 0, stopped: 0 };
  }

  open(opts) {
    const s = new Session(this, opts);
    if (this.sessions.size >= this.settings.maxSessions) {
      // The oldest closed session goes first; if none is closed, the oldest is stopped.
      let victim = null;
      for (const existing of this.sessions.values()) { if (existing.closed) { victim = existing; break; } }
      if (victim === null) { victim = this.sessions.values().next().value; if (victim) victim.stop('the session table is full'); }
      if (victim) this.sessions.delete(victim.id);
    }
    this.sessions.set(s.id, s);
    this.counters.opened++;
    return s;
  }

  get(id) { return this.sessions.get(id) || null; }

  list() { return Array.from(this.sessions.values()).map((s) => s.summary()); }

  forget(s) { this.sessions.delete(s.id); }

  /** Stop one session, every session of one agent or class, or all of them. @returns {number} how many */
  stop(which, reason) {
    let n = 0;
    for (const s of Array.from(this.sessions.values())) {
      if (which !== undefined && which !== null && which !== '*' && s.id !== which && s.agent !== which && s.agentClass !== which) continue;
      if (s.stop(reason || 'stopped by the kill switch')) { n++; this.counters.stopped++; }
    }
    return n;
  }

  stopAll(reason) { return this.stop('*', reason); }

  sweep(now) {
    const cut = now - this.settings.sessionIdleMs;
    for (const [id, s] of this.sessions) {
      if (s.closed || (s.now() - s.started > this.settings.ms * 4 && s.trace.length !== 0 && new Date(s.trace[s.trace.length - 1].time).getTime() < cut)) {
        this.sessions.delete(id);
      }
    }
  }

  emit(entry, session) { this.hooks.emit(entry, session); }
  alarm(id, session, tool) { this.counters.refused++; this.hooks.alarm(id, session, tool); }
  fault(e, where) { this.hooks.fault(e, where); }
  sign(text) { return this.hooks.sign(text); }
  get redact() { return this.hooks.redact; }
}

module.exports = { Registry, Session, describe, callHash, redactArgs, IRREVERSIBLE, OWNER_KEY };
