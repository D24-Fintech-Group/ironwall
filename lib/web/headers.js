'use strict';

/**
 * The security headers that lib/response.js does not send on its own, and the Content
 * Security Policy.
 *
 * lib/response.js already sends, each only where the application set nothing itself:
 * X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Strict-Transport-Security over
 * HTTPS, Cross-Origin-Opener-Policy, Origin-Agent-Cluster, X-Permitted-Cross-Domain-Policies
 * and a policy without script-src. Added here:
 *
 *   Cross-Origin-Resource-Policy  on this application's own dynamic answers (HTML and JSON),
 *                                 where no browser loads them as a subresource anyway, so
 *                                 that another site cannot read or measure them. Not on
 *                                 static files, scripts or anything the application shares
 *                                 cross-origin itself.
 *   Permissions-Policy            only once the team says which browser features the
 *                                 application uses: switching one off that it needs breaks
 *                                 it silently.
 *   Cross-Origin-Embedder-Policy  same: require-corp refuses every third-party embed that
 *                                 does not opt in.
 *   script-src with a nonce       when the application asks for one per response.
 */

const crypto = require('node:crypto');

/** The policy suggested at startup; sent only once `web.permissionsPolicy` says so. */
const SUGGESTED_PERMISSIONS = 'accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), publickey-credentials-get=(self), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()';
const SUGGESTED_SCRIPT_SRC = "script-src 'self'; object-src 'none'; base-uri 'self'";

// Answers this application builds for itself. Everything else (scripts, styles, fonts,
// images, downloads) may well be loaded by another site on purpose.
const OWN_CONTENT = /^(?:text\/html|text\/plain|application\/json|application\/xhtml\+xml|application\/[\w.+-]{0,40}\+json)(?:$|[;\s])/i;
const HTML_TYPE = /^(?:text\/html|application\/xhtml\+xml)(?:$|[;\s])/i;
const SCRIPT_TYPE = /^(?:application|text)\/(?:javascript|ecmascript|x-javascript)(?:$|[;\s])/i;
const NONCE = Symbol.for('ironwall.web.nonce');
const WEAK_POLICY = /unsafe-inline|unsafe-eval|script-src[^;]{0,200}(?:\s\*|\*\s)/i;

function isOwnContent(type) { return type !== '' && OWN_CONTENT.test(type); }
function isHtml(type) { return type !== '' && HTML_TYPE.test(type); }
function isScript(type) { return type !== '' && SCRIPT_TYPE.test(type); }

/**
 * A nonce for this response. The application calls it while rendering and puts the value on
 * its own script tags; the policy is completed with it when the headers go out.
 * @returns {string}
 */
function nonce(res) {
  if (res === null || typeof res !== 'object') throw new TypeError('ironwall: web.nonce(res) needs the response');
  let value = res[NONCE];
  if (value === undefined) {
    value = crypto.randomBytes(16).toString('base64');
    res[NONCE] = value;
  }
  return value;
}

/** Put a nonce into a policy: into its script-src when it has one, else as a new directive. */
function withNonce(policy, value) {
  const source = "'nonce-" + value + "'";
  if (policy.indexOf(source) !== -1) return policy;
  const m = /(?:^|;)\s{0,4}script-src(-elem)?\s/i.exec(policy);
  if (m === null) {
    const sep = policy.length === 0 || policy.trim().endsWith(';') ? '' : '; ';
    return policy + sep + 'script-src ' + source + " 'strict-dynamic' https: 'unsafe-inline'";
  }
  const at = m.index + m[0].length;
  return policy.slice(0, at) + source + ' ' + policy.slice(at);
}

/**
 * Send what is missing and judge what is there.
 * @param {Array} found findings are pushed here as { id, detail }
 */
function apply(ctx, res, status, settings, found) {
  const type = String(res.getHeader('content-type') || '');

  if (settings.corp !== false && res.getHeader('cross-origin-resource-policy') === undefined
      && isOwnContent(type) && res.getHeader('access-control-allow-origin') === undefined) {
    res.setHeader('Cross-Origin-Resource-Policy', settings.corp);
  }
  if (settings.permissionsPolicy !== false && res.getHeader('permissions-policy') === undefined && isHtml(type)) {
    res.setHeader('Permissions-Policy', settings.permissionsPolicy);
  }
  if (settings.coep !== false && res.getHeader('cross-origin-embedder-policy') === undefined && isHtml(type)) {
    res.setHeader('Cross-Origin-Embedder-Policy', settings.coep);
  }

  // ---- the policy ------------------------------------------------------------------------------
  const own = res[NONCE];
  const reportOnly = res.getHeader('content-security-policy-report-only');
  const policy = res.getHeader('content-security-policy');
  if (own !== undefined && policy !== undefined) {
    res.setHeader('Content-Security-Policy', withNonce(String(policy), own));
  } else if (own !== undefined && reportOnly === undefined) {
    res.setHeader('Content-Security-Policy', withNonce('', own));
  }
  if (policy !== undefined && isHtml(type) && WEAK_POLICY.test(String(policy))) {
    found.push({ id: 'web.csp-weak', detail: 'the policy allows inline or eval' });
  }

  // ---- data a stranger can load with a script tag -------------------------------------------------
  if (isScript(type) && ctx.hasCredentials && status < 400 && ctx.query.indexOf('callback') !== -1) {
    found.push({ id: 'web.script-loadable-data', detail: 'credentialed javascript answer with a callback parameter' });
  }
}

module.exports = { apply, nonce, withNonce, isOwnContent, isHtml, isScript, SUGGESTED_PERMISSIONS, SUGGESTED_SCRIPT_SRC, NONCE };
