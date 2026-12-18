'use strict';

/**
 * What a cache between this application and its users may keep, and what it may be made to
 * keep for somebody else.
 *
 * lib/response.js covers one case: a personal answer served under a static-looking URL
 * (cache deception) is marked no-store. Added here:
 *
 *   - a response that hands out a session cookie, or answers a sign-in route, is never
 *     storable. That one is certain, so it is set.
 *   - any other credentialed answer without a Cache-Control of its own: what to send is the
 *     team's call (a shared cache in front may be storing them on purpose), so it is
 *     reported with the exact header it would set, and sent once they say so.
 *   - an answer that says `public` although the request carried credentials: the
 *     application said so, so it is reported and left alone.
 *   - a cache key is the method, the URL and whatever `Vary` names. A value that reaches
 *     the answer from any other header is unkeyed: one request poisons the entry everybody
 *     else gets.
 */

// Headers the application may read that no cache keys on. They are not forwarded by the
// package when the proxy ranges are known; where they are not, they still reach the app.
const UNKEYED = [
  'x-forwarded-host', 'x-forwarded-scheme', 'x-forwarded-proto', 'x-forwarded-port',
  'x-forwarded-prefix', 'x-original-url', 'x-rewrite-url', 'x-host', 'x-original-host',
  'x-forwarded-server'
];
// Response headers a poisoned value is usually carried out in.
const CARRIERS = ['location', 'link', 'content-location', 'content-security-policy', 'refresh'];
const NO_STORE = /(?:^|[,\s])(?:no-store|private)(?:$|[,;\s])/i;
const PUBLIC = /(?:^|[,\s])public(?:$|[,;\s])/i;
const MAX_AGE = /(?:^|[,\s])s?-?max-age\s{0,4}=\s{0,4}([1-9]\d{0,9})/i;

function value(res, name) {
  const v = res.getHeader(name);
  if (v === undefined || v === null) return undefined;
  return Array.isArray(v) ? String(v[0]) : String(v);
}

/**
 * @param {object} ctx request context
 * @param {object} res response, headers not yet written
 * @param {number} status
 * @param {boolean} setsSession the response hands out a session cookie
 * @param {string|false} credentialed what to send on other credentialed answers, false to only report
 * @param {boolean} repairSession whether the session rule may set a header
 * @param {Array} found findings are pushed here as { id, detail }
 */
function apply(ctx, res, status, setsSession, credentialed, repairSession, found) {
  const cc = value(res, 'cache-control');

  if (cc === undefined) {
    if ((setsSession || ctx.isAuthRoute) && status < 400) {
      found.push({ id: 'web.cache-session-response', detail: setsSession ? 'a response that sets a session cookie was storable' : 'a sign-in answer was storable' });
      if (repairSession) res.setHeader('Cache-Control', 'no-store');
      return;
    }
    if (ctx.hasCredentials && status < 400 && status !== 304) {
      found.push({ id: 'web.cache-credentialed', detail: 'no Cache-Control on an answer to a signed-in request' });
      if (credentialed !== false) res.setHeader('Cache-Control', credentialed);
    }
  } else if (ctx.hasCredentials && status < 400 && !NO_STORE.test(cc) && (PUBLIC.test(cc) || MAX_AGE.test(cc))) {
    // The application chose this. Changing it would change how its pages are served.
    found.push({ id: 'web.cache-public-credentialed', detail: 'Cache-Control ' + cc.slice(0, 60) + ' on a signed-in answer' });
  }
}

/**
 * A value that arrived in a header no cache keys on and left again in the answer.
 * @returns {object|null} { id, detail }
 */
function unkeyed(ctx, res, status) {
  const headers = ctx.req.headers;
  let hit = '';
  let seen = '';
  for (let i = 0; i < UNKEYED.length; i++) {
    const v = headers[UNKEYED[i]];
    if (typeof v !== 'string' || v.length < 4 || v.length > 256) continue;
    seen = v;
    for (let j = 0; j < CARRIERS.length; j++) {
      const out = value(res, CARRIERS[j]);
      if (out !== undefined && out.indexOf(v) !== -1) { hit = UNKEYED[i] + ' in ' + CARRIERS[j]; break; }
    }
    if (hit !== '') break;
  }
  if (hit === '' || seen === '') return null;
  const cc = value(res, 'cache-control');
  const storable = (status === 200 || status === 301 || status === 302 || status === 404) && (cc === undefined || !NO_STORE.test(cc));
  if (!storable) return null;
  return { id: 'web.cache-unkeyed-input', detail: hit };
}

module.exports = { apply, unkeyed, UNKEYED, CARRIERS };
