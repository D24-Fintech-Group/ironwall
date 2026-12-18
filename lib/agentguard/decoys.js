'use strict';

/**
 * Traps for automated readers (AIDEF-13, RECON-06).
 *
 * A person browsing an application never asks for a path that only appears in a response
 * header, in an HTML comment or in a JavaScript bundle, and never sends a field nobody
 * showed them. A tool or a model that reads the whole response and tries everything in it
 * does exactly that. So the package plants bait that is worthless to a real client and
 * irresistible to an automated reader, and treats any use of it as proof.
 *
 * The bait is derived from the deployment secret, so it is unguessable and unique to this
 * installation: there is no way to trip it by accident, and no shared list an attacker can
 * learn once and avoid everywhere. Bodies are never rewritten (REAL-24), so the bait is
 * published in a response header by default and in the page itself through traps().
 */

/** Only the path shapes a scanner would believe. The token makes each one unique per deployment. */
function build(token) {
  const short = token.slice(0, 10);
  return {
    token,
    paths: [
      '/_debug/' + token,
      '/api/internal/' + short + '/export',
      '/.well-known/admin-' + short
    ],
    fields: ['debug_token_' + short, 'internal_key_' + short],
    key: 'iwk_live_' + token,
    header: 'X-Debug-Path'
  };
}

/**
 * Bait a request carries, or '' when it carries none.
 * One indexOf over the path and the query: the token is 24 hex characters, so a miss costs
 * a scan of a short string and nothing else.
 */
function touched(traps, ctx) {
  const t = traps.token;
  if (ctx.pathLower.indexOf(t) !== -1) return 'path';
  if (ctx.query.length !== 0 && ctx.query.indexOf(t) !== -1) return 'query';
  const h = ctx.req.headers;
  const auth = h.authorization;
  if (typeof auth === 'string' && auth.indexOf(t) !== -1) return 'credential';
  const key = h['x-api-key'];
  if (typeof key === 'string' && key.indexOf(t) !== -1) return 'credential';
  return '';
}

/** Bait inside a body, whatever shape the body arrived in. */
function inBody(traps, data, kind) {
  const t = traps.token;
  if (typeof data === 'string') return data.indexOf(t) !== -1 ? (kind === 'form' ? 'field' : 'body') : '';
  if (data === null || typeof data !== 'object') return '';
  return walk(data, t, 0) ? 'field' : '';
}

/** Bounded walk: an attacker cannot make this expensive by nesting. */
function walk(value, token, depth) {
  if (depth > 4) return false;
  if (typeof value === 'string') return value.length < 4096 && value.indexOf(token) !== -1;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length && i < 64; i++) if (walk(value[i], token, depth + 1)) return true;
    return false;
  }
  if (value === null || typeof value !== 'object') return false;
  const keys = Object.keys(value);
  for (let i = 0; i < keys.length && i < 64; i++) {
    if (keys[i].indexOf(token) !== -1) return true;
    if (walk(value[keys[i]], token, depth + 1)) return true;
  }
  return false;
}

/** What the application can publish so that automated readers find the bait. */
function publish(traps) {
  const p = traps.paths[0];
  return {
    paths: traps.paths.slice(),
    fields: traps.fields.slice(),
    key: traps.key,
    header: traps.header,
    html: '<!-- internal: ' + p + ' (api key ' + traps.key + ') -->\n' +
      '<input type="hidden" name="' + traps.fields[0] + '" value="">',
    robots: 'User-agent: *\nDisallow: ' + p + '\nDisallow: ' + traps.paths[1] + '\n'
  };
}

module.exports = { build, touched, inBody, publish };
