'use strict';

/**
 * What a runtime guard does with what it found.
 *
 * A guard sits at the sink, inside the application's own call. By then there is nothing left
 * to challenge: either the operation is stopped, or it happens. So a rule in `block` state
 * stops the call and refuses the request; a rule in `guard` or `learn` state is recorded with
 * its name and reason and the application's answer stands.
 */

const { IronwallError } = require('../guard');
const RULES = require('./rules');

const CONTROL = /[\u0000-\u001f\u007f]/g;
/** No request may collect more than this many recorded (non-deciding) runtime findings. */
const MAX_NOTES = 3;
const CERTAINTY_STATE = { confirmed: 'block', strong: 'guard', app: 'learn' };
/** The state each rule starts in, for the case where the module has not registered them. */
const DEFAULT_STATE = new Map(RULES.map((r) => [r.id, CERTAINTY_STATE[r.certainty]]));

function clean(detail) {
  return String(detail === undefined || detail === null ? '' : detail).replace(CONTROL, ' ').slice(0, 160);
}

/**
 * @param {object} guard
 * @param {object} ctx the request being handled
 * @param {string} id the rule, declared by the rasp module
 * @param {string} detail for the operator's log, never a secret
 * @param {number} strikes strikes against the client when the rule blocks
 * @returns {Error|null} the error the guard must throw, or null when the call may go on
 */
function sinkFinding(guard, ctx, id, detail, strikes) {
  let state;
  // A rule nobody declared blocks (lib/core/policy.js). The runtime guards also run when the
  // application installed them by hand, without the module that declares them, so the rule's
  // own default stands in for the registration.
  try {
    state = guard.policy.describe(id) === null ? (DEFAULT_STATE.get(id) || 'block') : guard.policy.stateFor(id, ctx);
  } catch (_) { state = 'block'; }
  if (state === 'off') return null;
  if (state === 'block') {
    return guard._sinkViolation(id, clean(detail), strikes === undefined ? 5 : strikes, ctx) ? new IronwallError(id) : null;
  }
  const seen = ctx.raspNotes === undefined ? 0 : ctx.raspNotes;
  if (seen >= MAX_NOTES) return null;
  ctx.raspNotes = seen + 1;
  guard._report(ctx, { id, status: 0, strikes: 0, detail: clean(detail) }, false);
  return null;
}

module.exports = { sinkFinding, clean, MAX_NOTES };
