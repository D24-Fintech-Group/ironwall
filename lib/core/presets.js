'use strict';

/**
 * Defaults and presets.
 *
 * DEFAULTS is every option's value when nobody sets it: the `standard` preset is exactly
 * that, so it merges nothing. A preset is a plain options object that is merged UNDER what
 * the user passes: the user's value wins, plain objects are merged key by key, arrays are
 * replaced. `routes` is the exception: the preset's routes go after the user's, because the
 * first matching route decides.
 */

const { DEFAULT_SCRIPT_EXTENSIONS } = require('../scanner');

const DEFAULT_AUTH_PATHS = /(?:^|\/)(?:log-?in|sign-?in|sign-?up|register|auth(?:enticate|orize)?|token|oauth\d?|session|sessions|password|passwd|forgot|reset|otp|2fa|mfa|verify|verification)(?:$|[\/?.])/i;

const DEFAULTS = {
  mode: 'block',
  sensitivity: 'strict',
  // The names this application answers to: "example.com, www.example.com" or a list. One
  // setting for every check that has to know the site (which Host is ours, which origin may
  // post a form or open a socket, where a redirect built from request input may point).
  // Without it those checks compare against the request's own Host, which covers cross-origin
  // but cannot tell a forged Host from a real one.
  domains: null,
  trustProxy: 'auto',
  requireProxy: false,
  allowlist: [],
  blocklist: [],
  limits: {
    url: 4096, pathSegments: 64, headers: 100, headerValue: 8192, cookies: 100, params: 500,
    body: '1mb', upload: '25mb', field: '256kb', jsonDepth: 32, jsonKeys: 10000,
    multipartParts: 200, files: 20, fieldNameLength: 200, fieldNesting: 5, arrayIndex: 1000, rangeParts: 5,
    inspectMs: 250, bodyTimeout: '30s'
  },
  methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  // allowGetBody and cookies.httpOnly follow the sensitivity when nobody sets them; these are their values at 'strict'.
  allowGetBody: false,
  methodOverride: 'strip',
  charsets: ['utf-8', 'utf8', 'us-ascii', 'ascii', 'iso-8859-1', 'latin1'],
  contentEncodings: ['gzip', 'x-gzip', 'deflate', 'br', 'zstd', 'identity'],
  inspectHeaders: true,
  emptyUserAgent: 'allow',
  jwt: true,
  rules: { disable: [], extra: [], modes: {} },
  defaultTier: 'sensitive',
  underAttack: false,
  strict: false,
  rateLimit: { window: '1m', max: 300 },
  authLimit: {
    paths: DEFAULT_AUTH_PATHS, window: '5m', max: 10, attempts: 60, failureStatuses: [401, 403],
    accountFields: ['username', 'email', 'login', 'user', 'phone', 'identifier'], accountMax: 20
  },
  probeLimit: { window: '1m', notFound: 40, denied: 30, strikes: 5 },
  ban: { strikeLimit: 10, halfLife: '10m', durations: ['10m', '1h', '24h', '7d'], banPrivate: false, maxTracked: 100000 },
  privateAddresses: 'exempt',
  scanner: { paths: true, userAgents: true, extensions: DEFAULT_SCRIPT_EXTENSIONS, allowPaths: null },
  aiCrawlers: { mode: 'limit', window: '1m', max: 30, allow: [] },
  csrf: { mode: 'auto', trustedOrigins: [], exclude: null, sameSite: 'allow', referer: true, token: false },
  headers: {
    contentTypeOptions: true, frameOptions: 'SAMEORIGIN', referrerPolicy: 'strict-origin-when-cross-origin',
    hsts: 'max-age=15552000; includeSubDomains', crossOriginOpenerPolicy: 'same-origin', crossOriginResourcePolicy: null,
    permittedCrossDomainPolicies: 'none', originAgentCluster: true, permissionsPolicy: null,
    csp: "object-src 'none'; base-uri 'self'; frame-ancestors 'self'", cspApi: "default-src 'none'; frame-ancestors 'none'",
    removePoweredBy: true, corsSanity: true
  },
  cookies: { secure: true, sameSite: 'Lax', httpOnly: 'session' },
  leakGuard: true,
  cacheDeception: true,
  openRedirect: 'evasive',
  protoCanary: true,
  graphql: {
    paths: ['/graphql', '/api/graphql'], maxDepth: 12, maxAliases: 30, maxFields: 2000, maxDirectives: 50, maxBatch: 10,
    introspection: 'auto', maxCost: 10000, maxTokens: 20000, defaultListSize: 20, maxVariableBytes: '64kb', maxVariableDepth: 16, persistedOnly: false
  },
  llm: {
    routes: null, threshold: 6, action: 'block', fields: null,
    scanQuery: true, scanWebsocket: true, scanHeaders: false,
    maxStrings: 400, maxScanBytes: '256kb', aggregate: true, sanitize: true,
    conversation: false, maxInputTokens: 0, output: true
  },
  uploads: {
    blockExtensions: ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht', 'jsp', 'jspx', 'jspf', 'asp', 'aspx', 'ashx', 'asmx', 'cer', 'asa', 'cgi', 'pl', 'py', 'rb', 'sh', 'bash', 'bat', 'cmd', 'com', 'exe', 'dll', 'scr', 'msi', 'jar', 'war', 'htaccess', 'htpasswd', 'config', 'shtml', 'hta', 'vbs', 'ps1', 'lnk'],
    strictMultipart: true, allowCompressed: false,
    // What the bytes of an uploaded file are allowed to be. Only a window of each file is read
    // (the first `scanBytes`, and the last for the formats whose structure lives at the end),
    // so the cost does not grow with the size of the upload.
    scanContent: true, scanBytes: '32kb', maxScannedFiles: 4,
    maxArchiveEntries: 2048, archiveBombRatio: 200
  },
  websocket: { origins: null, requireOrigin: false, maxMessageBytes: '1mb', messages: 120, window: '10s', maxConnectionsPerIp: 30, inspect: true },
  server: { headersTimeout: '15s', requestTimeout: null, keepAliveTimeout: null, maxRequestsPerSocket: null, maxConnectionsPerIp: 200, http2ResetBudget: 100, http2ResetWindow: '10s' },
  skip: null,
  // The runtime guards that need nothing from the application: a request value that reaches a
  // shell, a file path or an outbound destination is checked wherever it ends up. The database
  // guard is not here because it needs the client object: wall.protectDb(client).
  runtime: true,
  response: { status: 403, message: 'Request blocked', json: null, html: null, exposeReason: false, contact: null, format: 'auto' },
  failOpen: true,
  rejectionHook: true
};

const STATE_CHANGING = ['POST', 'PUT', 'PATCH', 'DELETE'];

// What an API does not need from a browser-facing firewall, and what it needs tighter.
const API = {
  // Always a JSON error, never an HTML page: the caller is a program.
  response: { format: 'json', html: null },
  limits: { url: 2048, headers: 60, cookies: 20, params: 100, body: '256kb', upload: '5mb', field: '64kb', jsonDepth: 16, jsonKeys: 2000, files: 5, multipartParts: 20 },
  // No HTML forms, so nothing legitimate overrides a method; a body on GET is a smuggling aid.
  methodOverride: 'block',
  allowGetBody: false,
  // A JSON API renders nothing: the strictest content policy and no framing at all.
  headers: { frameOptions: 'DENY', csp: "default-src 'none'; frame-ancestors 'none'", crossOriginResourcePolicy: 'same-origin' },
  openRedirect: 'strict'
};

const STRICT = {
  sensitivity: 'paranoid',
  strict: true,
  failOpen: false,
  methodOverride: 'block',
  allowGetBody: false,
  openRedirect: 'strict',
  graphql: { introspection: false, maxDepth: 8, maxAliases: 15, maxCost: 5000, maxBatch: 5 },
  headers: { frameOptions: 'DENY', csp: "object-src 'none'; base-uri 'self'; frame-ancestors 'none'" },
  cookies: { httpOnly: 'session' },
  websocket: { requireOrigin: true },
  ban: { strikeLimit: 6 },
  probeLimit: { notFound: 30, denied: 20 },
  score: { thresholds: { public: { guard: 60, block: 90 }, authenticated: { guard: 50, block: 80 }, sensitive: { guard: 40, block: 70 }, critical: { guard: 25, block: 50 } } }
};

const PRESETS = {
  /** The defaults, named. */
  standard: {},

  api: API,

  /** Every tightening that does not need knowledge of the application. */
  strict: STRICT,

  /** Every layer on at the strictest thresholds. */
  fintech: merge(STRICT, {
    limits: { url: 2048, body: '512kb', jsonDepth: 16, jsonKeys: 5000, params: 200 },
    rateLimit: { window: '1m', max: 120 },
    authLimit: { window: '15m', max: 20, attempts: 30, accountMax: 5 },
    probeLimit: { window: '1m', notFound: 20, denied: 15 },
    ban: { strikeLimit: 5 },
    score: { thresholds: { public: { guard: 50, block: 85 }, authenticated: { guard: 40, block: 75 }, sensitive: { guard: 30, block: 60 }, critical: { guard: 20, block: 45 } } },
    // Anything that changes state is treated as money until the team says otherwise. Listed
    // after the user's routes, so a route the team declared keeps its own tier.
    routes: [{ path: '/', methods: STATE_CHANGING, tier: 'critical' }]
  }),

  /**
   * An API whose callers are programs with keys: the `api` preset, fails closed, and the
   * connection limits the specification gives for streaming. Order-route limits are the
   * limits module's and pass through to it untouched.
   */
  trading: merge(API, {
    failOpen: false,
    websocket: { messages: 200, window: '10s', maxConnectionsPerIp: 10, requireOrigin: false },
    server: { maxConnectionsPerIp: 50 },
    score: { thresholds: { critical: { guard: 25, block: 50 } } }
  })
};

function isPlain(v) {
  if (v === null || typeof v !== 'object') return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/**
 * `over` merged onto `under`: plain objects key by key, everything else replaced. Neither
 * argument is changed. Keys that would reach a prototype are dropped.
 */
function merge(under, over) {
  if (!isPlain(over)) return over === undefined ? under : over;
  const out = {};
  if (isPlain(under)) for (const k of Object.keys(under)) if (k !== '__proto__') out[k] = isPlain(under[k]) ? merge(under[k], {}) : under[k];
  for (const k of Object.keys(over)) {
    if (k === '__proto__' || over[k] === undefined) continue;
    out[k] = isPlain(over[k]) ? merge(isPlain(out[k]) ? out[k] : undefined, over[k]) : over[k];
  }
  return out;
}

/** The preset's options object. Unknown names throw: a misspelt preset must not silently mean "standard". */
function preset(name) {
  if (typeof name !== 'string' || !Object.prototype.hasOwnProperty.call(PRESETS, name)) {
    throw new TypeError('ironwall: preset must be one of ' + Object.keys(PRESETS).join(', '));
  }
  return PRESETS[name];
}

function freeze(o) {
  if (isPlain(o) || Array.isArray(o)) { Object.freeze(o); for (const k of Object.keys(o)) freeze(o[k]); }
  return o;
}
freeze(PRESETS);
freeze(DEFAULTS);

module.exports = { PRESETS, DEFAULTS, DEFAULT_AUTH_PATHS, STATE_CHANGING, preset, merge, isPlain };
