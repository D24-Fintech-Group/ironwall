'use strict';

/**
 * Cross-origin resource sharing on the way out.
 *
 * Three jobs, in this order:
 *   1. a response that shares nothing with a request that came from one of this site's own
 *      subdomains gets Access-Control-Allow-Origin for that origin, and never credentials
 *      with it (REAL-20: own subdomains work without anybody configuring them);
 *   2. combinations a browser will not honour, or that can never have been meant, are taken
 *      out of the response: a null origin with credentials, an origin that only looks like
 *      this site because the application matched a prefix or a suffix;
 *   3. everything else that is loose (any origin reflected back together with credentials,
 *      a preflight that does not answer what was asked) is reported, not changed, because
 *      only the team knows which partners are meant to call them.
 */

const ORIGIN_RE = /^https?:\/\/[a-z0-9._-]{1,253}(?::\d{1,5})?$/i;
const IPV4_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
const METHOD_RE = /^[A-Za-z]{3,20}$/;

// Suffixes that registrations happen under, so that a.co.uk and b.co.uk are not one site.
// Not a full public suffix list: it only has to keep the common ones apart, and
// `web.corsOrigins` names anything this misjudges.
const MULTI_SUFFIX = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'sch.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'net.nz', 'org.nz', 'govt.nz',
  'co.za', 'org.za', 'com.br', 'net.br', 'org.br', 'gov.br', 'com.mx', 'com.ar', 'com.co',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'co.kr', 'or.kr', 'com.sg', 'com.hk', 'com.tw',
  'co.in', 'net.in', 'org.in', 'gov.in', 'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'com.tr',
  'com.pl', 'com.ua', 'co.il', 'com.my', 'co.id', 'com.ph', 'com.vn', 'co.th', 'com.sa',
  'com.eg', 'com.ng', 'co.ke', 'com.pk', 'com.bd', 'com.pe', 'com.ve', 'com.uy', 'com.ec',
  'co.cr', 'com.do', 'com.gt', 'com.pa', 'com.es', 'com.pt', 'com.ru', 'com.cy', 'com.gr'
]);

/** The host of an origin, lowercased and without its port. '' when it is not an origin. */
function hostOf(origin) {
  if (typeof origin !== 'string' || origin.length === 0 || origin.length > 300) return '';
  if (!ORIGIN_RE.test(origin)) return '';
  const start = origin.indexOf('//') + 2;
  let end = origin.indexOf(':', start);
  if (end === -1) end = origin.length;
  return origin.slice(start, end).toLowerCase();
}

/** The registrable part of a host: api.shop.example.co.uk -> example.co.uk. */
function siteOf(host) {
  if (host.length === 0 || IPV4_RE.test(host) || host.indexOf(':') !== -1) return host;
  const labels = host.split('.');
  if (labels.length <= 2) return host;
  const last2 = labels[labels.length - 2] + '.' + labels[labels.length - 1];
  if (MULTI_SUFFIX.has(last2)) return labels.length >= 3 ? labels.slice(-3).join('.') : host;
  return last2;
}

/** Two hosts that belong to the same registrable domain, so one is the other's subdomain. */
function sameSite(a, b) {
  if (a === '' || b === '') return false;
  if (a === b) return true;
  if (IPV4_RE.test(a) || IPV4_RE.test(b)) return false;
  return siteOf(a) === siteOf(b);
}

/**
 * An origin that is not this site but was allowed because the application compared the
 * beginning or the end of the string instead of the whole host.
 * @returns {string} 'suffix', 'prefix' or ''
 */
function lookalike(originHost, ownHost) {
  const site = siteOf(ownHost);
  if (site.length < 4 || originHost === '') return '';
  if (originHost.length > site.length && originHost.endsWith(site) && originHost.charCodeAt(originHost.length - site.length - 1) !== 46) return 'suffix';
  if (originHost.startsWith(site + '.')) return 'prefix';
  if (originHost.length > ownHost.length && originHost.endsWith(ownHost) && originHost.charCodeAt(originHost.length - ownHost.length - 1) !== 46) return 'suffix';
  return '';
}

function headerValue(res, name) {
  const v = res.getHeader(name);
  if (v === undefined || v === null) return undefined;
  return Array.isArray(v) ? String(v[0]) : String(v);
}

/** Add Origin to Vary, keeping what the application put there. */
function varyOrigin(res) {
  // Vary set as an array is a list of keys, not alternatives: taking the first and writing it
  // back as the whole header would drop the rest, and a shared cache in front would then serve
  // one user's personalised response to another.
  const raw = res.getHeader('vary');
  const cur = raw === undefined || raw === null ? undefined : (Array.isArray(raw) ? raw.map(String).join(', ') : String(raw));
  if (cur === undefined) { res.setHeader('Vary', 'Origin'); return; }
  if (cur === '*' || /(?:^|,\s{0,4})origin(?:\s{0,4},|$)/i.test(cur)) return;
  res.setHeader('Vary', cur + ', Origin');
}

/**
 * Judge and complete the cross-origin headers of one response.
 *
 * @param {object} ctx request context
 * @param {object} res the response, headers not yet written
 * @param {object} settings module settings
 * @param {Function} act (ruleId) -> 'off' | 'learn' | 'guard' | 'block'; headers are only
 *        changed for a rule that is in `block`, which is where a confirmed finding starts
 * @returns {Array<{id: string, detail: string}>} what was found, for the operator's log
 */
function apply(ctx, res, settings, act) {
  const out = [];
  const origin = ctx.req.headers.origin;
  const acao = headerValue(res, 'access-control-allow-origin');
  const creds = headerValue(res, 'access-control-allow-credentials');
  const credentialed = creds !== undefined && creds.toLowerCase() === 'true';
  const preflight = ctx.req.method === 'OPTIONS' && ctx.req.headers['access-control-request-method'] !== undefined;

  if (acao === undefined) {
    // Nothing shared. Only this site's own subdomains are let in, and never with credentials:
    // a cross-origin read without credentials shows the stranger no more than it already has.
    // A response that already names credentials is left untouched even so: the application set
    // Access-Control-Allow-Credentials and withheld the origin, and filling the origin in here
    // would complete a credentialed share it deliberately did not make.
    if (settings.corsSubdomains && !credentialed && typeof origin === 'string' && origin !== 'null') {
      const oh = hostOf(origin);
      // A real subdomain, not merely the same registrable domain: siteOf() works from a short
      // suffix list rather than the public suffix list, so on a shared host (*.vercel.app,
      // *.pages.dev, *.github.io) every unrelated tenant would count as this site's own.
      // sameSite() stays as it is below, where it only decides what to report.
      if (oh !== '' && oh !== ctx.host && (oh.endsWith('.' + ctx.host) || settings.corsOrigins.has(origin.toLowerCase()))) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        varyOrigin(res);
        if (preflight) {
          const m = String(ctx.req.headers['access-control-request-method'] || '');
          if (METHOD_RE.test(m) && headerValue(res, 'access-control-allow-methods') === undefined) res.setHeader('Access-Control-Allow-Methods', m.toUpperCase());
          const rh = ctx.req.headers['access-control-request-headers'];
          if (typeof rh === 'string' && rh.length !== 0 && rh.length <= 1024 && headerValue(res, 'access-control-allow-headers') === undefined) res.setHeader('Access-Control-Allow-Headers', rh);
        }
      }
    }
    return out;
  }

  // ---- what the application shared, judged ---------------------------------------------------
  if (acao === 'null') {
    // "null" is the origin of a sandboxed frame, a data: document and a local file. Nobody can
    // be identified by it, so sharing a credentialed answer with it shares it with everybody.
    if (credentialed) {
      out.push({ id: 'web.cors-null-origin', detail: 'null origin with credentials' });
      if (act('web.cors-null-origin') === 'block') {
        res.removeHeader('access-control-allow-credentials');
        res.removeHeader('access-control-allow-origin');
      }
    } else {
      out.push({ id: 'web.cors-permissive', detail: 'null origin allowed' });
    }
    return out;
  }

  const allowHost = acao === '*' ? '' : hostOf(acao);
  if (acao !== '*' && allowHost === '') {
    // Not one origin: a list, a bare host or a trailing slash. A browser honours none of them.
    out.push({ id: 'web.cors-permissive', detail: 'allow-origin is not one origin' });
  } else if (acao !== '*' && !sameSite(allowHost, ctx.host) && !settings.corsOrigins.has(acao.toLowerCase())) {
    const look = lookalike(allowHost, ctx.host);
    if (look !== '') {
      out.push({ id: 'web.cors-lookalike-origin', detail: look + ' match: ' + allowHost.slice(0, 80) });
      if (act('web.cors-lookalike-origin') === 'block') {
        res.removeHeader('access-control-allow-credentials');
        res.removeHeader('access-control-allow-origin');
        varyOrigin(res);
      }
    } else if (credentialed && typeof origin === 'string' && acao === origin) {
      // The origin came back because it was asked for, not because it is on a list.
      out.push({ id: 'web.cors-reflected-origin', detail: 'reflected ' + allowHost.slice(0, 80) + ' with credentials' });
    }
    if (headerValue(res, 'vary') === undefined && typeof origin === 'string' && acao === origin) varyOrigin(res);
  }

  if (credentialed) {
    const ah = headerValue(res, 'access-control-allow-headers');
    const am = headerValue(res, 'access-control-allow-methods');
    const ae = headerValue(res, 'access-control-expose-headers');
    if (ah === '*' || am === '*' || ae === '*') out.push({ id: 'web.cors-permissive', detail: 'wildcard allow-headers or allow-methods with credentials' });
  }

  if (preflight) {
    const want = String(ctx.req.headers['access-control-request-method'] || '').toUpperCase();
    const am = headerValue(res, 'access-control-allow-methods');
    if (am === undefined) out.push({ id: 'web.cors-preflight-mismatch', detail: 'preflight allowed an origin but named no method' });
    else if (am !== '*' && METHOD_RE.test(want) && am.toUpperCase().split(',').map((s) => s.trim()).indexOf(want) === -1) {
      out.push({ id: 'web.cors-preflight-mismatch', detail: 'preflight does not allow ' + want });
    }
  }
  return out;
}

module.exports = { apply, hostOf, siteOf, sameSite, lookalike, varyOrigin, headerValue };
