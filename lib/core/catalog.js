'use strict';

/**
 * The catalogue of the checks that were in the package before protection modules existed.
 *
 * Those checks (the signature engine, the protocol checks, the limits, the runtime guards,
 * the language-model guard) return finding ids without declaring them anywhere. A report can
 * only name what has been declared, so every id family they can return is listed here with a
 * title, the rows of the specification it serves and the protection it belongs to. The
 * reporting module registers the list with the policy; test/report-catalog.test.js fails when
 * the code can return an id whose family is missing.
 *
 * One entry is one id family ("sqli.*"). Besides the fields the policy reads it carries:
 *   protection  the group it is reported under (see PROTECTIONS)
 *   scope       where it applies: undefined (every route), 'auth' (sign-in routes), 'graphql',
 *               'llm' (routes that feed a model), 'ws' (WebSocket), 'call' (a runtime guard:
 *               it covers every route once the application has installed it), 'library'
 *               (a helper the application calls; it belongs to no route)
 *   engine      true when the family is a set of signatures of the rule engine
 *   on(cfg)     whether the configuration leaves it switched on (absent: always)
 *
 * These long-standing checks block: certainty is 'confirmed' for all of them. The guard
 * declares risk.guard, risk.block and guard.check-failed itself; they are not repeated
 * here, only filed under a protection (CORE_DECLARED).
 */

const PROTECTIONS = [
  { name: 'injection', title: 'attack payloads in any input (signature engine)' },
  { name: 'protocol', title: 'HTTP protocol, host and path rules' },
  { name: 'limits', title: 'size, depth and time limits on requests' },
  { name: 'rate', title: 'rate limits and bans' },
  { name: 'auth', title: 'sign-in abuse and token tampering' },
  { name: 'recon', title: 'scanners and probing' },
  { name: 'bots', title: 'declared bots and crawlers' },
  { name: 'csrf', title: 'cross-site request forgery' },
  { name: 'uploads', title: 'uploads and multipart bodies' },
  { name: 'response', title: 'open redirects and error detail in responses' },
  { name: 'graphql', title: 'GraphQL query limits' },
  { name: 'websocket', title: 'WebSocket origin, rate and size' },
  { name: 'llm', title: 'prompt injection and model output' },
  { name: 'runtime', title: 'guards at the database, shell, file and outbound call' },
  { name: 'agent', title: 'agent tool calls' },
  { name: 'risk', title: 'risk score and fail policy' }
];

function entry(id, protection, title, spec, category, weight, extra) {
  return Object.assign({ id, title, spec, certainty: 'confirmed', weight, category, protection }, extra);
}

const CATALOG = [
  // ---- signature engine (lib/rules) and the runtime guards that share its families ----------------
  entry('sqli.*', 'injection', 'SQL injection payload, or a query changed by request input', ['INJ-02', 'SIG-02', 'SIG-03', 'SIG-04', 'SIG-05', 'SIG-06', 'RASP-02'], 'injection', 100, { engine: true }),
  entry('nosql.*', 'injection', 'query operator or JavaScript smuggled into a NoSQL query', ['INJ-03', 'SIG-07', 'RASP-03'], 'injection', 100, { engine: true }),
  entry('cmdi.*', 'injection', 'shell command injection', ['INJ-05', 'SIG-12', 'RASP-05'], 'injection', 100, { engine: true }),
  entry('code.*', 'injection', 'code injection (Node.js, PHP, Python, Java)', ['SIG-13', 'INJ-11'], 'injection', 100, { engine: true }),
  entry('deser.*', 'injection', 'serialized object or function marker', ['INJ-11', 'SIG-16'], 'injection', 100, { engine: true }),
  entry('jndi.*', 'injection', 'well-known exploit string (JNDI lookup, Spring4Shell, Text4Shell)', ['SIG-18', 'RECON-03'], 'injection', 100, { engine: true }),
  entry('lfi.*', 'injection', 'sensitive file or stream wrapper named in input', ['SIG-11', 'INJ-06'], 'injection', 100, { engine: true }),
  entry('trav.*', 'injection', 'path traversal sequence', ['SIG-11', 'INJ-06'], 'injection', 100, { engine: true }),
  entry('enc.*', 'injection', 'null byte or overlong UTF-8 used to slip past a filter', ['SIG-27', 'CORE-12'], 'injection', 100, { engine: true }),
  entry('xxe.*', 'injection', 'XML external entity', ['INJ-08', 'SIG-17'], 'injection', 100, { engine: true }),
  entry('ldap.*', 'injection', 'LDAP filter injection', ['INJ-15', 'SIG-30'], 'injection', 90, { engine: true }),
  entry('xpath.*', 'injection', 'XPath injection', ['INJ-15', 'SIG-30'], 'injection', 90, { engine: true }),
  entry('proto.*', 'injection', 'prototype pollution key, or a polluted prototype found at run time', ['INJ-10', 'SIG-15'], 'injection', 100, { engine: true }),
  entry('ssrf.*', 'injection', 'request forgery target: internal address, cloud metadata, callback domain', ['INJ-07', 'SIG-10', 'SIG-25', 'SIG-31', 'RASP-06'], 'injection', 100, { engine: true }),
  entry('crlf.*', 'injection', 'header, response-splitting or mail-header injection', ['INJ-13', 'INJ-16', 'SIG-19', 'SIG-30'], 'injection', 100, { engine: true }),
  entry('ssti.*', 'injection', 'template injection probe', ['INJ-09', 'SIG-14'], 'injection', 100, { engine: true }),
  entry('xss.*', 'injection', 'script injection', ['SIG-09', 'WEB-01'], 'injection', 100, { engine: true }),
  entry('rule.*', 'injection', 'several weak signatures in one request add up to an attack', ['SIG-01', 'SCORE-07'], 'injection', 80),

  // ---- protocol (lib/protocol.js, lib/server.js) ---------------------------------------------------
  entry('protocol.*', 'protocol', 'malformed or ambiguous HTTP: smuggling, bad host, path tricks, bypass headers', ['HTTP-01', 'HTTP-02', 'HTTP-04', 'HTTP-06', 'HTTP-10', 'HTTP-11', 'INJ-14', 'SIG-21', 'SIG-22', 'RECON-07'], 'protocol', 90),
  entry('origin.*', 'protocol', 'request that did not come through the configured proxy', ['CORE-16'], 'protocol', 100, { on: (cfg) => cfg.originSecret !== null || cfg.requireProxy === true }),
  entry('http2.*', 'protocol', 'HTTP/2 rapid-reset flood', ['HTTP-07'], 'flood', 100, { on: (cfg) => cfg.server !== null && cfg.server.http2ResetBudget > 0 }),

  // ---- limits (lib/body.js, lib/guard.js) ------------------------------------------------------------
  entry('body.*', 'limits', 'body too large, too slow, wrongly encoded, a decompression bomb or carrying a denied key', ['HTTP-02', 'HTTP-03', 'HTTP-05', 'INJ-20'], 'resource', 70),
  entry('json.*', 'limits', 'JSON nested too deep or with too many keys', ['INJ-21'], 'resource', 70),
  entry('params.*', 'limits', 'too many parameters', ['HTTP-02', 'INJ-19'], 'resource', 60),
  entry('field.*', 'limits', 'field name too long, nested too deep or with a runaway index', ['HTTP-02', 'INJ-21'], 'resource', 60),
  entry('limit.*', 'limits', 'inspection ran out of its time budget', ['CORE-08', 'RATE-09', 'INJ-12'], 'resource', 70),

  // ---- rate limits and bans ----------------------------------------------------------------------------
  entry('rate.*', 'rate', 'request rate over the limit', ['RATE-01', 'RATE-07', 'RATE-14'], 'rate', 50, { on: (cfg) => cfg.rateLimit !== null || cfg.routes.some((r) => !!r.rateLimit) }),
  entry('ip.*', 'rate', 'address banned or on the blocklist', ['RATE-06', 'PERF-02', 'SCORE-08'], 'reputation', 100, { on: (cfg) => cfg.ban !== null || cfg.blocklist.size !== 0 }),

  // ---- sign-in and tokens --------------------------------------------------------------------------------
  entry('auth.*', 'auth', 'too many sign-in attempts or failures', ['AUTH-03', 'RATE-16', 'RATE-17'], 'credential', 60, { scope: 'auth', on: (cfg) => cfg.authLimit !== null }),
  entry('jwt.*', 'auth', 'token with algorithm "none" or an embedded key', ['SIG-20', 'SESS-04', 'SESS-12'], 'credential', 100, { on: (cfg) => cfg.jwt === true }),

  // ---- reconnaissance and bots -----------------------------------------------------------------------------
  entry('scanner.*', 'recon', 'scanner path, dotfile, server-script extension or attack tool', ['RECON-01', 'RECON-03', 'SIG-24', 'HTTP-12'], 'recon', 90, { on: (cfg) => cfg.scanner !== null }),
  entry('probe.*', 'recon', 'burst of not-found or denied responses from one client', ['RECON-02', 'RATE-16'], 'recon', 60, { on: (cfg) => cfg.probeLimit !== null }),
  entry('bot.*', 'bots', 'declared crawler or missing user agent refused by policy', ['TRAF-05'], 'automation', 40, { on: (cfg) => cfg.emptyUserAgent === 'block' || cfg.aiCrawlers.mode !== 'allow' }),

  // ---- browser ---------------------------------------------------------------------------------------------
  entry('csrf.*', 'csrf', 'state-changing request from another site', ['WEB-07'], 'browser', 80, { on: (cfg) => cfg.csrf !== null }),
  entry('redirect.*', 'response', 'redirect to a target the application did not mean', ['INJ-24'], 'browser', 70, { on: (cfg) => cfg.openRedirect !== 'off' }),
  entry('leak.*', 'response', 'stack trace or error detail in a response', ['WEB-16', 'RECON-05'], 'disclosure', 50, { on: (cfg) => cfg.leakGuard === true }),

  // ---- uploads -----------------------------------------------------------------------------------------------
  entry('multipart.*', 'uploads', 'multipart body two parsers would read differently', ['FILE-02', 'HTTP-04', 'HTTP-06'], 'upload', 80, { on: (cfg) => cfg.uploads.strictMultipart === true }),
  entry('upload.*', 'uploads', 'upload with a server-script extension, a hostile file name, or contents that are not what the name and type claim', ['FILE-02', 'SIG-32'], 'upload', 100, { on: (cfg) => cfg.uploads.blockExtensions.size !== 0 || cfg.uploads.scanContent === true }),

  // ---- content-specific ----------------------------------------------------------------------------------------
  entry('graphql.*', 'graphql', 'GraphQL query too deep, too costly, batched or introspecting', ['API-04', 'SIG-29'], 'resource', 80, { scope: 'graphql', on: (cfg) => cfg.graphql !== null }),
  entry('ws.*', 'websocket', 'WebSocket from another site, too many connections, messages too fast or too large', ['API-05'], 'websocket', 70, { scope: 'ws', on: (cfg) => cfg.websocket !== null }),
  entry('llm.*', 'llm', 'prompt injection in model input, or a leak in model output', ['LLM-01', 'LLM-03', 'LLM-04', 'LLM-06', 'LLM-07', 'LLM-10', 'SIG-23'], 'llm', 80, { scope: 'llm', on: (cfg) => cfg.llm !== null }),
  entry('tool.*', 'agent', 'agent tool call outside its allowlist, schema or budget', ['AGENT-01', 'AGENT-02', 'AGENT-18'], 'agent', 80, { scope: 'library' }),

  // ---- runtime guards (lib/rasp) ---------------------------------------------------------------------------------
  entry('path.*', 'runtime', 'file path that leaves its base folder', ['RASP-04', 'INJ-06'], 'injection', 100, { scope: 'call' }),
  entry('egress.*', 'runtime', 'outbound connection to a host that is not on the allowlist', ['RASP-06', 'INJ-07'], 'egress', 80, { scope: 'call' }),

  // ---- score and fail policy ----------------------------------------------------------------------------------------
  entry('internal.*', 'risk', 'inspection failed and failOpen is off', ['CORE-06', 'SELF-14'], 'fail-policy', 100)
];

// Families whose rules the guard declares itself, and the protection they are reported under.
const CORE_DECLARED = { risk: 'risk', guard: 'risk' };

/** "sqli.union-select" -> "sqli". */
function familyOf(id) {
  const dot = id.indexOf('.');
  return dot === -1 ? id : id.slice(0, dot);
}

const BY_FAMILY = new Map();
const BY_ID = new Map();
for (const e of CATALOG) {
  if (e.id.endsWith('.*')) BY_FAMILY.set(e.id.slice(0, -2), e); else BY_ID.set(e.id, e);
}

/** The catalogue entry a finding id falls under, or null. */
function lookup(id) {
  const key = String(id).toLowerCase();
  return BY_ID.get(key) || BY_FAMILY.get(familyOf(key.endsWith('.*') ? key.slice(0, -2) : key)) || null;
}

/** The protection a rule of the core is reported under, or '' when the catalogue does not know it. */
function protectionOf(id) {
  const e = lookup(id);
  if (e !== null) return e.protection;
  return CORE_DECLARED[familyOf(String(id).toLowerCase())] || '';
}

/** True when the configuration leaves the family switched on. */
function switchedOn(e, cfg) {
  return typeof e.on !== 'function' || e.on(cfg) === true;
}

module.exports = { CATALOG, PROTECTIONS, CORE_DECLARED, lookup, protectionOf, familyOf, switchedOn };
