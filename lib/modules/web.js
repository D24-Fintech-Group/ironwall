'use strict';

/**
 * The web module: the HTTP envelope on the way in, and everything that leaves on the way out.
 *
 * On the way in it finishes what lib/protocol.js starts: duplicates of headers that may
 * appear once, a header block larger than any client sends, framing fields that cannot
 * belong to the protocol version, and a ceiling on how far a compressed body may inflate.
 *
 * On the way out it only ever adds what the application did not set itself, repairs what a
 * browser would otherwise drop (cookie prefixes), takes out the cross-origin combinations
 * that can never have been meant, and reports the rest. Bodies are never touched.
 *
 * Where a default would break an application the package knows nothing about (a permissions
 * policy, an embedder policy, cache headers on signed-in answers, a script-src), nothing is
 * sent: the startup report names the exact header, and one option or rule state sends it.
 */

const R = require('../core/request');
const envelope = require('../web/envelope');
const cookiesOut = require('../web/cookies');
const corsOut = require('../web/cors');
const headersOut = require('../web/headers');
const cacheOut = require('../web/cache');

const CORP_VALUES = ['same-origin', 'same-site', 'cross-origin'];
const COEP_VALUES = ['require-corp', 'credentialless'];
const CACHE_VALUES = ['private', 'no-store', 'private, no-store'];
const MAX_SEEN = 4000;
const SEEN_TTL = 3600000;
// Findings that are advice about the application's own configuration: the same answer would
// raise them again on every similar response, and they say nothing about the sender. They are
// counted for wall.web.findings() and the report, and kept out of the decision log.
const ADVICE = new Set([
  'web.cache-credentialed', 'web.cache-public-credentialed', 'web.csp-weak', 'web.cookie-session-prefix',
  'web.cookie-prefix-conflict', 'web.cors-permissive', 'web.cors-preflight-mismatch', 'web.script-loadable-data'
]);
const MAX_NOTES = 3;

function keys(options, allowed) {
  for (const k of Object.keys(options)) {
    if (!allowed.has(k)) throw new TypeError('ironwall: web.' + k + ' is not an option (allowed: ' + [...allowed].join(', ') + ')');
  }
}

function bool(v, name, dflt) {
  if (v === undefined) return dflt;
  if (v !== true && v !== false) throw new TypeError('ironwall: web.' + name + ' must be true or false');
  return v;
}

function count(v, name, dflt, min, max) {
  if (v === undefined) return dflt;
  if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max) throw new TypeError('ironwall: web.' + name + ' must be a number between ' + min + ' and ' + max);
  return v;
}

module.exports = {
  name: 'web',

  rules: [
    // ---- the envelope: what the request says about its own shape ------------------------------
    { id: 'web.duplicate-header', title: 'a header that may appear once arrived twice, so the request means two things', spec: ['HTTP-06', 'HTTP-02'], certainty: 'confirmed', category: 'protocol', status: 400, strikes: 3, weight: 100 },
    { id: 'web.header-block-oversize', title: 'a header block larger than any browser or client sends', spec: 'HTTP-02', certainty: 'confirmed', category: 'protocol', status: 431, strikes: 2, weight: 100 },
    { id: 'web.framing-mismatch', title: 'framing headers that cannot belong to this protocol version', spec: 'HTTP-06', certainty: 'confirmed', category: 'protocol', status: 400, strikes: 5, weight: 100 },

    // ---- the answer: judged after the request was decided, so none of these carry risk ---------
    { id: 'web.cors-null-origin', title: 'a credentialed answer shared with the null origin', spec: 'WEB-26', certainty: 'confirmed', category: 'cors', weight: 0 },
    { id: 'web.cors-lookalike-origin', title: 'cross-origin access given to a host that only looks like this site', spec: 'WEB-26', certainty: 'confirmed', category: 'cors', weight: 0 },
    { id: 'web.cors-reflected-origin', title: 'any origin is reflected back together with credentials', spec: ['WEB-08', 'WEB-26'], certainty: 'app', category: 'cors', weight: 0 },
    { id: 'web.cors-permissive', title: 'a cross-origin header no browser will honour', spec: 'WEB-26', certainty: 'app', category: 'cors', weight: 0 },
    { id: 'web.cors-preflight-mismatch', title: 'a preflight that does not answer what was asked', spec: 'WEB-08', certainty: 'app', category: 'cors', weight: 0 },
    { id: 'web.cookie-prefix', title: 'a cookie the browser would have dropped was completed', spec: 'WEB-10', certainty: 'confirmed', category: 'session', weight: 0 },
    { id: 'web.cookie-prefix-conflict', title: 'a __Host- cookie with a Domain or a Path the prefix forbids', spec: 'WEB-10', certainty: 'app', category: 'session', weight: 0 },
    { id: 'web.cookie-session-prefix', title: 'a session cookie any subdomain can overwrite', spec: 'WEB-10', certainty: 'app', category: 'session', weight: 0 },
    { id: 'web.cache-session-response', title: 'an answer that hands out a session was storable', spec: ['WEB-17', 'WEB-11'], certainty: 'confirmed', category: 'cache', weight: 0 },
    { id: 'web.cache-credentialed', title: 'a signed-in answer with no Cache-Control of its own', spec: ['WEB-17', 'WEB-11'], certainty: 'app', category: 'cache', weight: 0 },
    { id: 'web.cache-public-credentialed', title: 'a signed-in answer the application marked cacheable', spec: 'WEB-11', certainty: 'app', category: 'cache', weight: 0 },
    { id: 'web.cache-unkeyed-input', title: 'a value from a header no cache keys on came back in the answer', spec: 'WEB-11', certainty: 'app', category: 'cache', weight: 0 },
    { id: 'web.csp-weak', title: 'a content security policy that allows inline script or eval', spec: 'WEB-03', certainty: 'app', category: 'xss', weight: 0 },
    { id: 'web.script-loadable-data', title: 'a credentialed answer another site can load with a script tag', spec: 'WEB-20', certainty: 'app', category: 'leak', weight: 0 },
    { id: 'web.redirect-external', title: 'a redirect off this site built from a value in the request', spec: 'WEB-11', certainty: 'app', category: 'redirect', weight: 0 }
  ],

  configure(options, cfg) {
    const o = options === undefined ? {} : options;
    if (o === null || typeof o !== 'object' || Array.isArray(o)) throw new TypeError('ironwall: web must be an object');
    keys(o, new Set(['corp', 'permissionsPolicy', 'coep', 'credentialedCache', 'corsSubdomains', 'corsOrigins', 'cookies', 'maxHeaderBytes', 'maxCompressionRatio', 'minInflatedBytes']));

    let corp = o.corp === undefined ? 'same-origin' : o.corp;
    if (corp === true) corp = 'same-origin';
    if (corp !== false && (typeof corp !== 'string' || !CORP_VALUES.includes(corp))) throw new TypeError('ironwall: web.corp must be false or one of ' + CORP_VALUES.join(', '));

    let pp = o.permissionsPolicy === undefined ? false : o.permissionsPolicy;
    if (pp === true) pp = headersOut.SUGGESTED_PERMISSIONS;
    if (pp !== false && (typeof pp !== 'string' || pp.length === 0 || pp.length > 2048)) throw new TypeError('ironwall: web.permissionsPolicy must be false, true or a policy string');

    let coep = o.coep === undefined ? false : o.coep;
    if (coep === true) coep = 'require-corp';
    if (coep !== false && (typeof coep !== 'string' || !COEP_VALUES.includes(coep))) throw new TypeError('ironwall: web.coep must be false, true or one of ' + COEP_VALUES.join(', '));

    let cache = o.credentialedCache === undefined ? false : o.credentialedCache;
    if (cache === true) cache = 'private, no-store';
    if (cache !== false && (typeof cache !== 'string' || !CACHE_VALUES.includes(cache))) throw new TypeError('ironwall: web.credentialedCache must be false, true or one of ' + CACHE_VALUES.join(', '));

    const origins = new Set();
    if (o.corsOrigins !== undefined) {
      if (!Array.isArray(o.corsOrigins)) throw new TypeError('ironwall: web.corsOrigins must be an array of origins ("https://app.example.com")');
      for (const value of o.corsOrigins) {
        if (typeof value !== 'string' || corsOut.hostOf(value) === '') throw new TypeError('ironwall: web.corsOrigins must hold origins such as "https://app.example.com"');
        origins.add(value.toLowerCase());
      }
    }
    // The application's own names answer for each other: a response that shares with another
    // name of this same site is not sharing with somebody else, and must not be stripped.
    if (cfg !== undefined && cfg !== null && Array.isArray(cfg.domains)) {
      for (const d of cfg.domains) {
        if (d.startsWith('*.')) continue;
        origins.add('https://' + d);
        // http:// is a different origin, and one anybody on the network path can mint. It counts
        // as this site's own only where the site is not served over TLS yet, which is development.
        if (cfg.production !== true) origins.add('http://' + d);
      }
    }

    return {
      corp,
      permissionsPolicy: pp,
      coep,
      credentialedCache: cache,
      // Off: a firewall must not grant an origin the application did not grant. "Same site" is
      // decided from the host name, and on a shared platform (*.pages.dev, *.vercel.app,
      // *.github.io) the tenant next door shares it. Name the origins instead: `corsOrigins`.
      corsSubdomains: bool(o.corsSubdomains, 'corsSubdomains', false),
      corsOrigins: origins,
      cookies: bool(o.cookies, 'cookies', true),
      maxHeaderBytes: count(o.maxHeaderBytes, 'maxHeaderBytes', 32768, 4096, 1048576),
      maxCompressionRatio: count(o.maxCompressionRatio, 'maxCompressionRatio', 100, 2, 10000),
      minInflatedBytes: count(o.minInflatedBytes, 'minInflatedBytes', 65536, 1024, 16777216)
    };
  },

  create(guard, settings) {
    // What has already been said about a route, so that one misconfigured answer is reported
    // once an hour instead of on every request.
    const seen = new Map();
    const counts = new Map();

    const state = (id, ctx) => guard.policy.stateFor(id, ctx);

    /**
     * Report what the answer turned out to be. The request itself was decided long before.
     *
     * Advice about the application's own answer (a missing Cache-Control, a weak policy, a
     * cookie attribute) is counted and kept for `wall.web.findings()` and the report. It is
     * not written to the decision log: it says nothing about the request or its sender, and an
     * operator reading refusals should not have to read through it.
     */
    const say = (ctx, found) => {
      let said = 0;
      for (let i = 0; i < found.length && said < MAX_NOTES; i++) {
        const f = found[i];
        if (state(f.id, ctx) === 'off') continue;
        counts.set(f.id, (counts.get(f.id) || 0) + 1);
        guard.policy.note(ctx, f.id, f.detail);
        said++;
        if (ADVICE.has(f.id)) continue;
        const key = R.routeKey(ctx) + '|' + f.id;
        const until = seen.get(key);
        if (until !== undefined && until > ctx.now) continue;
        if (seen.size >= MAX_SEEN) seen.clear();
        seen.set(key, ctx.now + SEEN_TTL);
        ctx.state = state(f.id, ctx);
        guard._report(ctx, { id: f.id, status: 0, strikes: 0, detail: f.detail }, false);
      }
    };

    /** A redirect off this site whose target was built from something in the request. */
    const redirect = (ctx, res) => {
      if (ctx.redirectCandidates === null) return null;
      const raw = res.getHeader('location');
      if (raw === undefined || raw === null) return null;
      const location = (Array.isArray(raw) ? String(raw[0]) : String(raw)).trim();
      if (location.length < 4 || location.length > 2048) return null;
      let tainted = false;
      const cands = ctx.redirectCandidates;
      for (let i = 0; i < cands.length; i++) {
        if (cands[i].length >= 4 && location.indexOf(cands[i]) !== -1) { tainted = true; break; }
      }
      // The request carried more redirect-shaped values than are kept: report the target anyway
      // rather than go quiet, for the same reason lib/response.js checks it.
      if (!tainted && ctx.redirectCandidatesTruncated !== true) return null;
      let target;
      try { target = new URL(location, 'http://' + (ctx.hostHeader || 'localhost')); } catch (_) { return null; }
      if (target.protocol !== 'http:' && target.protocol !== 'https:') return null; // lib/response.js refuses these
      const host = target.hostname.toLowerCase();
      if (host === '' || host === ctx.host) return null;
      if (guard.cfg.allowedRedirectHosts !== null && guard.cfg.allowedRedirectHosts(host)) return null;
      if (corsOut.sameSite(host, ctx.host)) return null;
      return { id: 'web.redirect-external', detail: 'to ' + host.slice(0, 80) + ', built from a request value' };
    };

    return {
      start(report) {
        report.add({
          module: 'web', level: 'ok', check: 'security headers',
          detail: settings.corp === false
            ? 'nosniff, frame, referrer, HSTS and the policy come from the response defaults'
            : 'Cross-Origin-Resource-Policy ' + settings.corp + ' on this application\'s own HTML and JSON answers, where it set none'
        });
        report.add({
          module: 'web', level: 'ok', check: 'http envelope',
          detail: 'duplicate singleton headers, header blocks over ' + settings.maxHeaderBytes + ' bytes and framing that does not match the protocol version are refused; a compressed body may inflate ' + settings.maxCompressionRatio + ':1'
        });
        if (settings.permissionsPolicy === false) {
          report.decision({
            id: 'web.permissions-policy', module: 'web',
            question: 'Which browser features does this application use (camera, microphone, geolocation, payment)?',
            suggestion: 'Permissions-Policy: ' + headersOut.SUGGESTED_PERMISSIONS,
            evidence: 'not sent: switching off a feature the application does use breaks it with no error. Send exactly that header with web: { permissionsPolicy: true }, or pass your own policy string.'
          });
        } else report.add({ module: 'web', level: 'ok', check: 'permissions policy', detail: 'sent on HTML answers that set none' });
        if (settings.coep === false) {
          report.decision({
            id: 'web.coep', module: 'web',
            question: 'May this application require every third-party embed to opt in (cross-origin isolation)?',
            suggestion: 'Cross-Origin-Embedder-Policy: require-corp',
            evidence: 'not sent: it stops every iframe, image and script from a site that does not send CORP or CORS. Send it with web: { coep: true } once the embeds are known.'
          });
        } else report.add({ module: 'web', level: 'ok', check: 'cross-origin isolation', detail: 'Cross-Origin-Embedder-Policy ' + settings.coep });
        if (settings.credentialedCache === false) {
          report.decision({
            id: 'web.credentialed-cache', module: 'web',
            question: 'Should answers to signed-in requests that carry no Cache-Control of their own be marked unstorable?',
            suggestion: 'Cache-Control: private, no-store',
            evidence: 'reported only: a shared cache in front may be storing them on purpose. Answers that hand out a session cookie are already no-store. Send it with web: { credentialedCache: true }.'
          });
        } else report.add({ module: 'web', level: 'ok', check: 'cache of signed-in answers', detail: 'Cache-Control ' + settings.credentialedCache });
        report.decision({
          id: 'web.csp-script-src', module: 'web',
          question: 'Where may this application load script from?',
          suggestion: "Content-Security-Policy: " + headersOut.SUGGESTED_SCRIPT_SRC,
          evidence: 'the default policy has object-src, base-uri and frame-ancestors but no script-src, so it does not stop injected script. Call wall.web.nonce(res) while rendering to get a nonce policy per response, or set headers: { csp: "..." }.'
        });
        if (guard.cfg.domains.length === 0) {
          report.decision({
            id: 'web.domains', module: 'web',
            question: 'Which host names does this application answer to?',
            suggestion: "domains: 'example.com, www.example.com'",
            evidence: 'not set: the Host header is checked for shape but not against a list, so a forged one still reaches the application and its links. Naming them also tells cross-site posts, sockets and redirects apart from this site\'s own, in one setting.'
          });
        } else {
          report.add({ module: 'web', level: 'ok', check: 'host names', detail: guard.cfg.domains.join(', ') + ' (and their subdomains): any other Host is refused, and they are this site for CSRF, sockets, redirects and CORS' });
        }
        if (guard.cfg.openRedirect !== 'strict') {
          report.decision({
            id: 'web.open-redirect', module: 'web',
            question: 'May a redirect target built from a request value point off this site?',
            suggestion: "openRedirect: 'strict', allowedRedirectHosts: ['partner.example.com']",
            evidence: 'reported only (web.redirect-external): evasive targets are already refused, but an ordinary external one is how a sign-in link is turned into a phishing link.'
          });
        } else report.add({ module: 'web', level: 'ok', check: 'open redirect', detail: 'external targets built from request values are refused' });
      },

      head(ctx) {
        return envelope.check(ctx, settings);
      },

      response(ctx, res, status) {
        const found = [];
        const mayChange = ctx.mode === 'block';

        const sc = res.getHeader('set-cookie');
        let session = false;
        if (sc !== undefined && sc !== null) {
          const list = Array.isArray(sc) ? sc : [sc];
          session = cookiesOut.setsSession(list);
          if (settings.cookies) {
            const repair = mayChange && state('web.cookie-prefix', ctx) === 'block';
            let changed = false;
            const out = new Array(list.length);
            for (let i = 0; i < list.length; i++) {
              const before = String(list[i]);
              const after = cookiesOut.harden(before, ctx, repair, found);
              out[i] = after;
              if (after !== before) changed = true;
            }
            if (changed) res.setHeader('Set-Cookie', Array.isArray(sc) ? out : out[0]);
          }
        }
        cacheOut.apply(ctx, res, status, session, settings.credentialedCache,
          mayChange && state('web.cache-session-response', ctx) === 'block', found);

        headersOut.apply(ctx, res, status, settings, found);

        if (ctx.req.headers.origin !== undefined || res.getHeader('access-control-allow-origin') !== undefined) {
          const corsFound = corsOut.apply(ctx, res, settings, (id) => (mayChange ? state(id, ctx) : 'learn'));
          for (let i = 0; i < corsFound.length; i++) found.push(corsFound[i]);
        }

        const poisoned = cacheOut.unkeyed(ctx, res, status);
        if (poisoned !== null) found.push(poisoned);

        if (status >= 300 && status < 400) {
          const r = redirect(ctx, res);
          if (r !== null) found.push(r);
        }

        if (found.length !== 0) say(ctx, found);
      },

      sweep(now) {
        if (seen.size === 0) return;
        for (const [key, until] of seen) if (until <= now) seen.delete(key);
      },

      api: {
        /** A nonce for this response; the policy is completed with it when the headers go out. */
        nonce(res) { return headersOut.nonce(res); },
        /** How often each finding has been seen since startup, for the report and the CLI. */
        findings() {
          const out = {};
          for (const [id, n] of counts) out[id] = n;
          return out;
        }
      }
    };
  }
};
