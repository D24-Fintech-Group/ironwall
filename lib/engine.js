'use strict';

/**
 * Rule engine: one pass of a multi-pattern prefilter over the normalised value,
 * then only the rules whose literals were seen are evaluated.
 */

const { Matcher } = require('./ac');
const { normalize, F_NUL, F_OVERLONG, F_CRLF, F_UNDECODED } = require('./normalize');
const { LOC } = require('./loc');
const { performance } = require('perf_hooks');

const BUILTIN = [].concat(
  require('./rules/sqli'),
  require('./rules/web'),
  require('./rules/exec'),
  require('./rules/net')
);

const FLAG_BITS = { nul: F_NUL, overlong: F_OVERLONG, crlf: F_CRLF, undecoded: F_UNDECODED };

// The separators every cmdi rule is written around. The shell reading is only worth building
// for a value that has one of them.
const SHELL_CONTEXT = /[;|&`]|\$\(/;

// Values longer than CHUNK are inspected in overlapping windows. This bounds the time of any
// single regular-expression run and lets the caller enforce a time budget between windows.
// A payload shorter than OVERLAP is always seen whole in at least one window.
const CHUNK = 32768;
const OVERLAP = 2048;
const EDGE_START = 1; // the value continues before this window
const EDGE_END = 2;   // the value continues after this window
const VARIANTS = new Set(['norm', 'd1', 'raw', 'jn', 'nows']);

function compileDisable(list) {
  if (!list || list.length === 0) return () => false;
  const exact = new Set();
  const prefixes = [];
  for (const item of list) {
    const s = String(item).toLowerCase();
    if (s.endsWith('*')) prefixes.push(s.slice(0, -1));
    else { exact.add(s); prefixes.push(s + '.'); }
  }
  return (id) => {
    if (exact.has(id)) return true;
    for (let i = 0; i < prefixes.length; i++) if (id.startsWith(prefixes[i])) return true;
    return false;
  };
}

/**
 * The first match of a filtered rule that its `post` filter accepts, searching on from the match
 * already rejected. Bounded: a value engineered to hold many near misses must not become a long
 * scan of its own.
 * @returns {Array|null} the accepted match
 */
function postMatch(r, subject, rejected, nv) {
  const re = r.postScan;
  re.lastIndex = rejected.index + (rejected[0].length === 0 ? 1 : rejected[0].length);
  for (let tries = 0; tries < 32; tries++) {
    const m = re.exec(subject);
    if (m === null) return null;
    if (r.post(m, nv)) return m;
    if (m[0].length === 0) re.lastIndex++;
  }
  return null;
}

function validateRule(r) {
  if (!r || typeof r.id !== 'string' || !/^[a-z0-9]+\.[a-z0-9-]+$/.test(r.id)) throw new TypeError('ironwall: rule id must look like "category.name": ' + (r && r.id));
  if (!(r.re instanceof RegExp)) throw new TypeError('ironwall: rule ' + r.id + ' needs a RegExp `re`');
  if (r.re.global || r.re.sticky) throw new TypeError('ironwall: rule ' + r.id + ' must not use the g or y flag');
  if (!(r.s >= 1 && r.s <= 5)) throw new TypeError('ironwall: rule ' + r.id + ' needs a score `s` from 1 to 5');
  if (r.v !== undefined && !VARIANTS.has(r.v)) throw new TypeError('ironwall: rule ' + r.id + ' has an unknown variant ' + r.v);
  if (r.flag !== undefined && FLAG_BITS[r.flag] === undefined) throw new TypeError('ironwall: rule ' + r.id + ' has an unknown flag ' + r.flag);
  if ((!r.lits || r.lits.length === 0) && r.flag === undefined) throw new TypeError('ironwall: rule ' + r.id + ' needs prefilter literals (`lits`) or a `flag`');
  for (const group of [r.lits, r.and]) {
    if (group) for (const lit of group) {
      if (typeof lit !== 'string' || lit.length === 0 || lit !== lit.toLowerCase()) throw new TypeError('ironwall: rule ' + r.id + ' literals must be non-empty lower-case strings');
    }
  }
  if (r.and && r.and.length && !(r.lits && r.lits.length) && r.flag === undefined) throw new TypeError('ironwall: rule ' + r.id + ' has `and` literals without `lits`');
}

class Engine {
  /**
   * @param {object} [opts]
   * @param {number} [opts.level=2] highest rule level to load (1 balanced, 2 strict, 3 paranoid)
   * @param {string[]} [opts.disable] rule ids, categories ("xss") or prefixes ("sqli.*") to leave out
   * @param {object[]} [opts.extraRules] additional rules in the built-in format
   */
  constructor(opts) {
    opts = opts || {};
    const level = opts.level || 2;
    const isDisabled = compileDisable(opts.disable);
    const rules = [];
    const seen = new Set();
    for (const r of BUILTIN.concat(opts.extraRules || [])) {
      validateRule(r);
      if (seen.has(r.id)) throw new Error('ironwall: duplicate rule id ' + r.id);
      seen.add(r.id);
      if ((r.l || 1) > level) continue;
      if (isDisabled(r.id)) continue;
      const cat = r.id.slice(0, r.id.indexOf('.'));
      rules.push({
        id: r.id,
        cat,
        s: r.s,
        w: r.w === undefined ? LOC.ALL : r.w,
        v: r.v || 'norm',
        re: r.re,
        post: typeof r.post === 'function' ? r.post : null,
        // A filtered rule has to be able to look past a match its filter rejects, and the copy
        // that does that is built here rather than on every scan.
        postScan: typeof r.post === 'function' ? new RegExp(r.re.source, r.re.flags + 'g') : null,
        sql: cat === 'sqli',
        shell: cat === 'cmdi',
        flagBit: r.flag ? FLAG_BITS[r.flag] : 0,
        hasLits: !!(r.lits && r.lits.length),
        lits: r.lits || [],
        and: r.and || [],
        // bit 1: a primary literal (or the flag) was seen; bit 2: a secondary literal was seen
        need: (r.and && r.and.length) ? 3 : 1,
        d: r.d || r.id
      });
    }
    // Prefilter ids: rule index * 2 for the primary group, + 1 for the secondary ("and") group.
    const entries = [];
    this.flagRules = [];
    rules.forEach((r, i) => {
      for (const lit of r.lits) entries.push({ lit, id: i * 2 });
      for (const lit of r.and) entries.push({ lit, id: i * 2 + 1 });
      if (r.flagBit !== 0) this.flagRules.push(i);
    });
    this.rules = rules;
    this.level = level;
    this.matcher = new Matcher(entries);
    this._mark = new Uint8Array(rules.length * 2);
    this._list = [];
    this._bits = new Uint8Array(rules.length);
    this._cand = [];
    /** performance.now() value after which a long scan stops; 0 disables the check. */
    this.deadline = 0;
    /** Set when a scan was cut short by `deadline`. */
    this.timedOut = false;
  }

  /**
   * Inspect one value.
   * @param {string} value
   * @param {number} loc a LOC bit
   * @param {boolean} plus treat "+" as space
   * @param {Array|null} out matches are appended here when given
   * @param {Set<string>|null} [skip] categories or rule ids to ignore for this call
   * @returns {number} sum of the scores of the rules that matched
   */
  scan(value, loc, plus, out, skip) {
    const n = value.length;
    if (n === 0) return 0;
    if (n <= CHUNK) return this.scanNormalized(normalize(value, plus), loc, out, skip, 0);
    return this._scanLong(value, loc, plus, out, skip);
  }

  _scanLong(value, loc, plus, out, skip) {
    const n = value.length;
    const found = new Map();
    const tmp = [];
    let pos = 0;
    for (;;) {
      const end = Math.min(n, pos + CHUNK);
      const edge = (pos > 0 ? EDGE_START : 0) | (end < n ? EDGE_END : 0);
      tmp.length = 0;
      this.scanNormalized(normalize(value.slice(pos, end), plus), loc, tmp, skip, edge);
      for (let k = 0; k < tmp.length; k++) if (!found.has(tmp[k].id)) found.set(tmp[k].id, tmp[k]);
      if (end === n) break;
      if (this.deadline !== 0 && performance.now() > this.deadline) { this.timedOut = true; break; }
      pos = end - OVERLAP;
    }
    let score = 0;
    for (const m of found.values()) { score += m.score; if (out) out.push(m); }
    return score;
  }

  scanNormalized(nv, loc, out, skip, edge) {
    const list = this._list;
    const mark = this._mark;
    const bits = this._bits;
    const cand = this._cand;
    const rules = this.rules;
    list.length = 0;
    cand.length = 0;
    this.matcher.scan(nv.norm, mark, list);
    // A command name written in pieces ("c''url") carries none of the literals a command rule is
    // picked by, so the pass above cannot propose the rule and the retry below would never run.
    // The second reading is only built when the value also carries a shell separator: without
    // one no command rule can fire, whatever the name is spelled like, and the common value
    // pays nothing. `mark` dedupes across both passes.
    if (SHELL_CONTEXT.test(nv.norm)) {
      const sh = nv.shj;
      if (sh !== null) this.matcher.scan(sh, mark, list);
    }
    for (let k = 0; k < list.length; k++) {
      const id = list[k];
      mark[id] = 0;
      const i = id >> 1;
      if (bits[i] === 0) cand.push(i);
      bits[i] |= (id & 1) + 1;
    }
    const flags = nv.flags;
    if (flags !== 0) {
      const fr = this.flagRules;
      for (let k = 0; k < fr.length; k++) {
        const i = fr[k];
        if ((flags & rules[i].flagBit) !== 0) {
          if (bits[i] === 0) cand.push(i);
          bits[i] |= 1;
        }
      }
    }
    const n = cand.length;
    if (n === 0) return 0;
    let score = 0;
    for (let k = 0; k < n; k++) {
      const i = cand[k];
      const seen = bits[i];
      bits[i] = 0;
      const r = rules[i];
      if ((seen & r.need) !== r.need) continue;
      if ((r.w & loc) === 0) continue;
      if (!r.hasLits && (flags & r.flagBit) === 0) continue;
      if (skip && (skip.has(r.cat) || skip.has(r.id))) continue;
      const v = r.v;
      let subject = v === 'norm' ? nv.norm : v === 'd1' ? nv.d1 : v === 'raw' ? nv.rawd : v === 'jn' ? nv.jn : nv.nows;
      let m = r.re.exec(subject);
      if (m === null && r.sql) {
        const sq = nv.sql;
        if (sq !== null) { subject = sq; m = r.re.exec(sq); }
        if (m === null) {
          // PostgreSQL nests block comments; the flat reading above leaves the tail of one behind.
          const sn = nv.sqln;
          if (sn !== null) { subject = sn; m = r.re.exec(sn); }
        }
        if (m === null) {
          // A comment put inside a keyword ("UNI/**/ON") is a filter bypass, not valid SQL: the
          // text is read once more with the comments closed up rather than turned into a space.
          const sj = nv.sqlj;
          if (sj !== null) { subject = sj; m = r.re.exec(sj); }
        }
      }
      if (m === null && r.shell) {
        // The same trick in a shell: quoting written inside a command name splits the name
        // without changing what runs.
        const sh = nv.shj;
        if (sh !== null) { subject = sh; m = r.re.exec(sh); }
      }
      if (m === null) continue;
      if (r.post !== null && !r.post(m, nv)) {
        // `exec` returns the leftmost match, so a decoy early in the value would otherwise switch
        // the rule off for everything after it. Only four rules carry a filter, and the search
        // resumes where the rejected match ended, so an ordinary request pays nothing for this.
        m = postMatch(r, subject, m, nv);
        if (m === null) continue;
      }
      if (edge !== 0) {
        // A match that touches an artificial window boundary may be an artefact of the cut
        // ("^" or "$" matching where the value in fact continues). The neighbouring window
        // contains the same text away from its edges and decides.
        if ((edge & EDGE_START) !== 0 && m.index === 0) continue;
        if ((edge & EDGE_END) !== 0 && m.index + m[0].length === subject.length) continue;
      }
      score += r.s;
      if (out) out.push({ id: r.id, cat: r.cat, score: r.s, match: m[0].length > 96 ? m[0].slice(0, 96) : m[0] });
    }
    return score;
  }

  /** Rule catalogue, for documentation and tooling. */
  describe() {
    return this.rules.map((r) => ({ id: r.id, category: r.cat, score: r.s, description: r.d }));
  }
}

Engine.BUILTIN = BUILTIN;
Engine.CHUNK = CHUNK;
Engine.OVERLAP = OVERLAP;

module.exports = { Engine, validateRule };
