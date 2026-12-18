'use strict';

/**
 * What the firewall found out about itself and the application before the first request.
 *
 * Every module adds what it checked at startup: what is on, what could not be switched on
 * and why, and the questions only the team can answer. Nothing here refuses anything; it is
 * the place where "nothing is silently off" is kept.
 */

const LEVELS = ['ok', 'info', 'warn', 'fail'];

class Report {
  constructor() {
    this.createdAt = Date.now();
    /** { module, level, check, detail } */
    this.findings = [];
    /** { id, module, question, suggestion, evidence } - things only the team can answer */
    this.decisions = [];
    this._seen = new Set();
  }

  /**
   * Record a startup finding.
   * @param {{module?: string, level: 'ok'|'info'|'warn'|'fail', check: string, detail?: string}} item
   */
  add(item) {
    if (!item || typeof item.check !== 'string') throw new TypeError('ironwall: a report finding needs a check name');
    const level = LEVELS.includes(item.level) ? item.level : 'info';
    this.findings.push({ module: item.module || 'core', level, check: item.check, detail: item.detail === undefined ? '' : String(item.detail) });
    return this;
  }

  /**
   * Record a question only the team can answer, with the answer the package would suggest.
   * The same id is recorded once.
   * @param {{id: string, module?: string, question: string, suggestion?: string, evidence?: string}} item
   */
  decision(item) {
    if (!item || typeof item.id !== 'string' || typeof item.question !== 'string') throw new TypeError('ironwall: a decision needs an id and a question');
    if (this._seen.has(item.id)) return this;
    this._seen.add(item.id);
    this.decisions.push({
      id: item.id, module: item.module || 'core', question: item.question,
      suggestion: item.suggestion === undefined ? '' : String(item.suggestion), evidence: item.evidence === undefined ? '' : String(item.evidence)
    });
    return this;
  }

  /** The worst level among the findings. */
  get level() {
    let worst = 0;
    for (const f of this.findings) { const i = LEVELS.indexOf(f.level); if (i > worst) worst = i; }
    return LEVELS[worst];
  }

  toJSON() {
    return { createdAt: new Date(this.createdAt).toISOString(), level: this.level, findings: this.findings, decisions: this.decisions };
  }
}

module.exports = { Report, LEVELS };
