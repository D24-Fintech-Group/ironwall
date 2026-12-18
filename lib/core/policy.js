'use strict';

/**
 * Policy: what a finding is allowed to do.
 *
 * Every check in the package names a rule when it finds something. What happens next is not
 * the check's business. It depends on the state the rule is in:
 *
 *   block   the request is refused
 *   guard   the client has to pass a check a real one can pass (a cool-down, a proof of work,
 *           a step-up the application supplies)
 *   learn   the finding is recorded and reported; the request goes on
 *   off     the check does not run
 *
 * A rule starts in the strongest state that cannot break an application it knows nothing
 * about: a confirmed attack payload blocks, a strong but uncertain signal guards, anything
 * that needs knowledge of the application learns. Configuration, a route, the learning
 * store and the emergency switches can move it.
 *
 * Findings that do not decide anything by themselves are signals. They add up to a risk
 * score from 0 to 100, and the route's tier says how much risk it tolerates.
 */

const STATES = ['off', 'learn', 'guard', 'block'];
const ALIAS = { detect: 'learn', monitor: 'learn', report: 'learn', challenge: 'guard', on: 'block', enforce: 'block' };
const TIERS = ['public', 'authenticated', 'sensitive', 'critical'];
// How sure a rule is of what it has seen, and the state that goes with it.
const CERTAINTY = { confirmed: 'block', strong: 'guard', app: 'learn' };
// Risk at which a request is guarded and at which it is refused, per tier. They sit above the
// weight of any single signal on purpose: one finding that only hints decides nothing, and a
// request has to carry several at once before it is asked for a check. A team that has seen
// its own traffic lowers them (score.thresholds); the `strict` preset already does.
const THRESHOLDS = {
  public: { guard: 70, block: 95 },
  authenticated: { guard: 60, block: 90 },
  sensitive: { guard: 50, block: 85 },
  critical: { guard: 30, block: 60 }
};
const RANK = { off: 0, learn: 1, guard: 2, block: 3 };
// The most a finding that only records may add to the risk of a request.
const LEARN_WEIGHT_CAP = 20;

function normState(value, where) {
  if (value === false) return 'off';
  if (value === true) return 'block';
  const s = ALIAS[value] || value;
  if (!STATES.includes(s)) throw new TypeError('ironwall: ' + where + ' must be one of ' + STATES.join(', ') + ' (also accepted: ' + Object.keys(ALIAS).join(', ') + ')');
  return s;
}

function normTier(value, where) {
  if (!TIERS.includes(value)) throw new TypeError('ironwall: ' + where + ' must be one of ' + TIERS.join(', '));
  return value;
}

/** "sqli.*" and "sqli." and "sqli" all mean the family; an id with no wildcard means itself. */
function splitPattern(key) {
  const k = String(key).toLowerCase();
  if (k.endsWith('.*')) return { prefix: k.slice(0, -1), exact: null };
  if (k.endsWith('.')) return { prefix: k, exact: null };
  return { prefix: k + '.', exact: k };
}

/** A table of rule-id patterns: exact ids first, then the longest matching family. */
class PatternTable {
  constructor() {
    this.exact = new Map();
    this.families = []; // [prefix, value], longest first
  }

  set(key, value) {
    const p = splitPattern(key);
    if (p.exact !== null) this.exact.set(p.exact, value);
    const at = this.families.findIndex((f) => f[0] === p.prefix);
    if (at !== -1) this.families[at][1] = value; else this.families.push([p.prefix, value]);
    this.families.sort((a, b) => b[0].length - a[0].length);
  }

  get(id) {
    const hit = this.exact.get(id);
    if (hit !== undefined) return hit;
    for (let i = 0; i < this.families.length; i++) if (id.startsWith(this.families[i][0])) return this.families[i][1];
    return undefined;
  }

  get size() { return this.exact.size + this.families.length; }
}

class Policy {
  /**
   * @param {object} cfg resolved configuration (mode, strict, underAttack, ruleModes, score)
   */
  constructor(cfg) {
    this.cfg = cfg;
    /** rule id -> descriptor, for every rule a module or the catalogue declared */
    this.rules = new Map();
    this.families = new PatternTable(); // declared families ("sqli.") -> descriptor
    this.overrides = new PatternTable(); // configuration
    this.moved = new Map(); // rule id -> { state, reason, at } set at run time (promotion, demotion)
    const modes = cfg.ruleModes || {};
    for (const key of Object.keys(modes)) this.overrides.set(key, normState(modes[key], 'rules.modes["' + key + '"]'));
    this.thresholds = {};
    for (const t of TIERS) this.thresholds[t] = Object.assign({}, THRESHOLDS[t], cfg.score && cfg.score.thresholds ? cfg.score.thresholds[t] : null);
    /** Set by the emergency switch: until this time everything only reports. */
    this.monitorUntil = 0;
    this._cache = new Map();
  }

  /**
   * Declare rules. A descriptor:
   *   id          'key.operator-payload', or a family 'sqli.*'
   *   title       one line a person can read in a report
   *   spec        the row or rows of the specification it implements, e.g. 'KEY-03'
   *   certainty   'confirmed' | 'strong' | 'app'  (decides the default state)
   *   state       overrides the default state for that certainty
   *   weight      0-100, what the finding adds to the risk score when it does not decide alone
   *   category    attack category, for the variety count ('injection', 'credential', 'recon', ...)
   *   status      HTTP status of a refusal (default: the configured block status)
   *   strikes     strikes against the client when it blocks
   *   since       package version that introduced the rule
   */
  register(rules, moduleName) {
    for (const r of rules) {
      if (!r || typeof r.id !== 'string') throw new TypeError('ironwall: a rule needs an id');
      const certainty = r.certainty || 'confirmed';
      if (CERTAINTY[certainty] === undefined) throw new TypeError('ironwall: rule ' + r.id + ' has an unknown certainty "' + certainty + '"');
      const d = {
        id: r.id.toLowerCase(), title: r.title || r.id, spec: r.spec === undefined ? [] : [].concat(r.spec), module: moduleName || r.module || 'core',
        certainty, state: r.state === undefined ? CERTAINTY[certainty] : normState(r.state, 'rule ' + r.id + ' state'),
        weight: typeof r.weight === 'number' ? r.weight : (certainty === 'confirmed' ? 100 : certainty === 'strong' ? 50 : 20),
        category: r.category || '', status: r.status || 0, strikes: r.strikes === undefined ? -1 : r.strikes, since: r.since || ''
      };
      const p = splitPattern(d.id);
      if (p.exact === null) this.families.set(d.id, d); else this.rules.set(d.id, d);
    }
    this._cache.clear();
  }

  /** The descriptor of a rule, or of the family it belongs to. */
  describe(id) {
    return this.rules.get(id) || this.families.get(id) || null;
  }

  /** Every declared rule and family, for reports. */
  list() {
    return [...this.rules.values(), ...this.families.families.map((f) => f[1])];
  }

  /**
   * The state a rule is in for a request.
   * Order: emergency switches, the route, configuration, a move made at run time, the rule's
   * own default. A rule nobody declared is one of the package's long-standing checks: it blocks.
   */
  stateFor(id, ctx) {
    if (ctx !== undefined && ctx !== null && ctx.route !== null && ctx.route !== undefined && ctx.route.modes !== undefined) {
      const viaRoute = ctx.route.modes.get(id);
      if (viaRoute !== undefined) return this._switches(viaRoute);
    }
    let state = this._cache.get(id);
    if (state === undefined) {
      state = this.overrides.get(id);
      if (state === undefined) {
        const moved = this.moved.get(id);
        if (moved !== undefined) state = moved.state;
        else {
          const d = this.describe(id);
          state = d === null ? 'block' : d.state;
        }
      }
      if (this._cache.size > 4096) this._cache.clear();
      this._cache.set(id, state);
    }
    return this._switches(state);
  }

  _switches(state) {
    if (state === 'off') return 'off';
    if (this.monitorUntil !== 0) {
      if (Date.now() < this.monitorUntil) return 'learn';
      this.monitorUntil = 0;
    }
    // Under attack a strong signal is enough.
    if (this.cfg.underAttack === true && state === 'guard') return 'block';
    return state;
  }

  /**
   * Move a rule at run time: promotion out of learning, demotion of a rule that was seen
   * stopping real users. Configuration still wins over a move.
   * @returns {boolean} true when the state changed
   */
  move(id, state, reason) {
    const to = normState(state, 'state');
    const key = id.toLowerCase();
    const before = this.stateFor(key, null);
    this.moved.set(key, { state: to, reason: reason || '', at: Date.now() });
    this._cache.clear();
    return before !== this.stateFor(key, null);
  }

  /** Undo a move. */
  restore(id) {
    const had = this.moved.delete(id.toLowerCase());
    this._cache.clear();
    return had;
  }

  /** Everything only reports until `until` (epoch milliseconds). 0 ends it. */
  monitorOnly(until) {
    this.monitorUntil = until > Date.now() ? until : 0;
  }

  // ---- signals and risk -------------------------------------------------------------------------

  /**
   * Record a finding that does not decide the request by itself.
   * @returns {number} the request's risk so far, 0-100
   */
  note(ctx, id, detail, weight) {
    const state = this.stateFor(id, ctx);
    if (state === 'off') return ctx.risk;
    const d = this.describe(id);
    let w = typeof weight === 'number' ? weight : (d === null ? 20 : d.weight);
    // A rule that is not allowed to decide on its own is not allowed to decide through the risk
    // score either: in learn it may raise doubt, never enough of it by itself.
    if (state === 'learn' && w > LEARN_WEIGHT_CAP) w = LEARN_WEIGHT_CAP;
    if (ctx.signals === null) ctx.signals = [];
    if (ctx.signals.length < 32) ctx.signals.push({ rule: id, weight: w, detail: detail || '', category: d === null ? '' : d.category });
    // Independent pieces of evidence: each one removes its share of the remaining doubt.
    ctx.risk = Math.round(100 - (100 - ctx.risk) * (1 - Math.min(Math.max(w, 0), 100) / 100));
    return ctx.risk;
  }

  /**
   * What the accumulated risk asks for on this route.
   * @returns {'allow'|'guard'|'block'}
   */
  riskAction(ctx) {
    if (ctx.risk === 0) return 'allow';
    const t = this.thresholds[ctx.tier] || this.thresholds.sensitive;
    if (ctx.risk >= t.block) return 'block';
    if (ctx.risk >= t.guard) return 'guard';
    return 'allow';
  }
}

module.exports = { Policy, PatternTable, STATES, TIERS, THRESHOLDS, CERTAINTY, RANK, normState, normTier };
