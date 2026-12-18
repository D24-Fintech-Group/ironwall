'use strict';

/**
 * Aho-Corasick multi-pattern matcher compiled to a dense DFA.
 *
 * The rule engine holds a few hundred regular expressions. Running all of them
 * on every value would be slow, so each rule declares a handful of literal
 * substrings without which it cannot match. One linear pass of this automaton
 * over a value reports which rules are worth evaluating; for ordinary traffic
 * that set is empty.
 *
 * Input is expected to be lower-cased already. Characters that appear in no
 * pattern share one transition class, which keeps the table small.
 */
class Matcher {
  /**
   * @param {Array<{lit: string, id: number}>} entries literal -> rule index (a literal may repeat with different ids)
   */
  constructor(entries) {
    const cls = new Uint8Array(128);
    let k = 1; // class 0 = "any character not used by a pattern"
    for (const e of entries) {
      for (let i = 0; i < e.lit.length; i++) {
        const c = e.lit.charCodeAt(i);
        if (c >= 128) throw new Error('ironwall: prefilter literals must be ASCII: ' + JSON.stringify(e.lit));
        if (cls[c] === 0) { if (k > 255) throw new Error('ironwall: too many distinct characters'); cls[c] = k++; }
      }
    }
    const K = k;
    // trie
    let trans = [new Int32Array(K).fill(-1)];
    const outSets = [null];
    for (const e of entries) {
      if (e.lit.length === 0) throw new Error('ironwall: empty prefilter literal');
      let st = 0;
      for (let i = 0; i < e.lit.length; i++) {
        const c = cls[e.lit.charCodeAt(i)];
        if (trans[st][c] === -1) {
          trans[st][c] = trans.length;
          trans.push(new Int32Array(K).fill(-1));
          outSets.push(null);
        }
        st = trans[st][c];
      }
      if (outSets[st] === null) outSets[st] = new Set();
      outSets[st].add(e.id);
    }
    const n = trans.length;
    const fail = new Int32Array(n);
    const next = new Int32Array(n * K);
    // breadth-first: resolve failure links and complete the DFA
    const queue = [];
    for (let c = 0; c < K; c++) {
      const t = trans[0][c];
      if (t === -1) next[c] = 0;
      else { next[c] = t; fail[t] = 0; queue.push(t); }
    }
    for (let qi = 0; qi < queue.length; qi++) {
      const s = queue[qi];
      const f = fail[s];
      if (outSets[f] !== null) {
        if (outSets[s] === null) outSets[s] = new Set(outSets[f]);
        else for (const id of outSets[f]) outSets[s].add(id);
      }
      for (let c = 0; c < K; c++) {
        const t = trans[s][c];
        if (t === -1) next[s * K + c] = next[f * K + c];
        else { next[s * K + c] = t; fail[t] = next[f * K + c]; queue.push(t); }
      }
    }
    trans = null;
    this.K = K;
    this.cls = cls;
    this.next = next;
    this.hasOut = new Uint8Array(n);
    this.outs = new Array(n);
    for (let i = 0; i < n; i++) {
      if (outSets[i] !== null) { this.hasOut[i] = 1; this.outs[i] = Int32Array.from(outSets[i]); } else this.outs[i] = null;
    }
    this.states = n;
  }

  /**
   * Scan `s` and push the id of every pattern owner found (once each) onto `list`.
   * `mark` must be a zeroed Uint8Array sized to the number of ids; the caller resets it.
   */
  scan(s, mark, list) {
    const next = this.next;
    const cls = this.cls;
    const K = this.K;
    const hasOut = this.hasOut;
    let st = 0;
    for (let i = 0, n = s.length; i < n; i++) {
      const c = s.charCodeAt(i);
      st = next[st * K + (c < 128 ? cls[c] : 0)];
      if (hasOut[st] === 1) {
        const o = this.outs[st];
        for (let j = 0; j < o.length; j++) {
          const r = o[j];
          if (mark[r] === 0) { mark[r] = 1; list.push(r); }
        }
      }
    }
  }
}

module.exports = { Matcher };
