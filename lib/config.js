'use strict';

/**
 * Option handling. Every option has a default; unknown option names throw, because
 * a misspelt security setting that is silently ignored is worse than a crash at startup.
 *
 * Options arrive in layers (lib/core/layers.js): the package defaults, the organisation's
 * policy file, the project's options with its preset under them, then the routes. What comes
 * out also says what was loosened (cfg.loosened) and what looks unsafe (cfg.warnings).
 */

const { parseDuration, parseBytes, compileMatcher, compileHostMatcher, hasOwn } = require('./util');
const { DEFAULTS, DEFAULT_AUTH_PATHS, merge, isPlain } = require('./core/presets');
const layers = require('./core/layers');
const { CidrSet, CLOUDFLARE_RANGES, LOOPBACK_RANGES, PRIVATE_RANGES } = require('./ip');
const { compileExtensions, DEFAULT_SCRIPT_EXTENSIONS } = require('./scanner');
const { PatternTable, normState, normTier } = require('./core/policy');
const { Modules } = require('./core/modules');

const SENSITIVITY = {
  balanced: { level: 1, blockScore: 5 },
  strict: { level: 2, blockScore: 4 },
  paranoid: { level: 3, blockScore: 3 }
};

/** Set on an options object by whoever loaded it from a file, so that keys written out in that file are reported. */
const CONFIG_FILE = Symbol.for('ironwall.config.file');
const DAY_MS = 86400000;

const TOP_LEVEL = new Set([
  'preset', 'policyFile', 'exceptions', 'projects', 'project', 'configVersion', 'environment', 'dangerouslyDisable',
  'mode', 'sensitivity', 'domains', 'trustProxy', 'clientIpHeader', 'requireProxy', 'originSecret', 'allowedHosts',
  'allowlist', 'blocklist', 'limits', 'methods', 'allowGetBody', 'methodOverride', 'rewriteHeaders', 'forwardedHost', 'rules', 'rateLimit', 'authLimit', 'probeLimit',
  'ban', 'scanner', 'aiCrawlers', 'csrf', 'headers', 'cookies', 'leakGuard', 'cacheDeception', 'openRedirect',
  'allowedRedirectHosts', 'graphql', 'llm', 'websocket', 'server', 'routes', 'skip', 'uploads', 'response', 'onBlock',
  'log', 'failOpen', 'protoCanary', 'charsets', 'contentEncodings', 'inspectHeaders', 'emptyUserAgent', 'jwt', 'rejectionHook', 'runtime',
  'privateAddresses', 'defaultTier', 'score', 'stepUp', 'underAttack', 'strict', 'secret', 'identify'
]);
const ROUTE_KEYS = new Set(['path', 'methods', 'mode', 'sensitivity', 'skip', 'rules', 'rateLimit', 'limits', 'denyKeys', 'csrf', 'llm', 'allowHtml', 'graphql', 'tier', 'public',
  'audience', 'dangerouslyAllowUnverifiedAutomation', 'fromPreset']);
// Options that hold a key. They take { env: 'NAME' } in place of the value.
const SECRET_OPTIONS = [['secret'], ['csrf', 'token', 'secret'], ['originSecret', 'value']];
// Names somebody might hope would switch the firewall off from outside the code. None is read.
const ENV_SWITCH = /^IRONWALL_(?:MODE|DISABLED?|ENABLED?|OFF|ON|MONITOR|MONITOR_ONLY|BYPASS|SKIP|ALLOW_ALL|FAIL_?OPEN|DRY_?RUN|DETECT|DETECT_ONLY|LEARN|LEARN_ONLY|SENSITIVITY|STRICT|UNDER_ATTACK|PRESET)$/;
// Paths no application serves: a pattern that matches all of them matches everything.
const PROBE_PATHS = ['/', '/ironwall-probe-7f3a', '/api/ironwall-probe-7f3a/x'];

function checkKeys(obj, allowed, where) {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) throw new TypeError('ironwall: unknown option "' + (where ? where + '.' : '') + k + '"');
  }
}

function section(user, key, defaults) {
  const v = user[key];
  if (v === false) return null;
  if (v === undefined || v === true) return Object.assign({}, defaults);
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new TypeError('ironwall: option "' + key + '" must be an object, true or false');
  checkKeys(v, new Set(Object.keys(defaults)), key);
  return Object.assign({}, defaults, v);
}

// A host name, with "*." allowed in front of it. Addresses pass too: a deployment may answer to one.
const DOMAIN_RE = /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

/**
 * The names this application answers to. One setting, because every check that has to know
 * the site needs the same answer: `domains: 'example.com, www.example.com'`, or a list. A
 * whole origin ("https://app.example.com/") may be pasted in; the scheme, port and path are
 * dropped, so the same string works wherever a team copied it from.
 */
function domainList(value) {
  if (value === undefined || value === null || value === false) return [];
  if (typeof value !== 'string' && !Array.isArray(value)) throw new TypeError('ironwall: domains must be a host name, a comma-separated list of them, or an array');
  const out = [];
  for (const item of Array.isArray(value) ? value : value.split(/[\s,;]+/)) {
    if (typeof item !== 'string') throw new TypeError('ironwall: domains must hold host names such as "example.com"');
    const given = item.trim();
    if (given === '') continue;
    let s = given.toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
    const slash = s.indexOf('/');
    if (slash !== -1) s = s.slice(0, slash);
    if (s.charCodeAt(0) === 91) { const e = s.indexOf(']'); if (e !== -1) s = s.slice(0, e + 1); }
    else { const c = s.lastIndexOf(':'); if (c !== -1 && /^\d{1,5}$/.test(s.slice(c + 1))) s = s.slice(0, c); }
    if (s.endsWith('.')) s = s.slice(0, -1);
    // Something was written and nothing is left of it ("https://", "//example.com", ":8080").
    // Dropping it silently would leave `domains` empty, and with it every check it switches on.
    if (s === '' || !DOMAIN_RE.test(s)) throw new TypeError('ironwall: domains: "' + given.slice(0, 60) + '" is not a host name. Pass the names this application answers to, for example "example.com, www.example.com".');
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

/**
 * The runtime guards that need nothing from the application. `true` installs all three,
 * `false` none, and an object says what each one is given:
 * `runtime: { fs: false, outbound: { allowHosts: ['metrics.internal'] } }`.
 */
function resolveRuntime(spec) {
  if (spec === undefined || spec === true) return { shell: {}, fs: {}, outbound: {} };
  if (spec === false) return null;
  if (!isPlain(spec)) throw new TypeError('ironwall: runtime must be true, false or an object of { shell, fs, outbound }');
  checkKeys(spec, new Set(['shell', 'fs', 'outbound']), 'runtime');
  const out = {};
  for (const name of ['shell', 'fs', 'outbound']) {
    const v = spec[name];
    if (v === false) { out[name] = null; continue; }
    if (v === undefined || v === true) { out[name] = {}; continue; }
    if (!isPlain(v)) throw new TypeError('ironwall: runtime.' + name + ' must be true, false or an options object');
    out[name] = v;
  }
  return out.shell === null && out.fs === null && out.outbound === null ? null : out;
}

function proxySet(spec) {
  // Not set: "auto". Two peers are believed and nobody else: Cloudflare's published ranges, whose
  // CF-Connecting-IP its edge always writes itself, and a peer on our own network, which is the
  // reverse proxy this process sits behind - the address it appended to X-Forwarded-For is the
  // visitor's (lib/protocol.js).
  if (spec === undefined || spec === null || spec === 'auto') return { any: false, set: null, preset: null, auto: true };
  if (spec === false) return { any: false, set: null, preset: null, auto: false };
  if (spec === true) return { any: true, set: null, preset: 'any', auto: false };
  const list = Array.isArray(spec) ? spec : [spec];
  const ranges = [];
  let preset = null;
  for (const item of list) {
    if (item === 'cloudflare') { ranges.push(...CLOUDFLARE_RANGES); preset = 'cloudflare'; }
    else if (item === 'loopback') ranges.push(...LOOPBACK_RANGES);
    else if (item === 'private') ranges.push(...PRIVATE_RANGES);
    else ranges.push(item);
  }
  return { any: false, set: new CidrSet(ranges), preset, auto: false };
}

const LLM_KEYS = new Set(['routes', 'threshold', 'action', 'fields', 'scanQuery', 'scanWebsocket', 'scanHeaders',
  'maxStrings', 'maxScanBytes', 'aggregate', 'sanitize', 'conversation', 'maxInputTokens', 'output']);
const LLM_OUTPUT_KEYS = new Set(['mode', 'allowedImageHosts', 'maxBytes', 'stream', 'systemPrompt', 'redactSecrets', 'minExfilLength']);
const LLM_CONVERSATION_KEYS = new Set(['header', 'field', 'threshold', 'halfLife', 'action', 'maxKeys']);

/** The output guard rewrites what the application sends on a route that feeds a model. */
function resolveLlmOutput(spec) {
  if (spec === false || spec === null) return null;
  const o = spec === true || spec === undefined ? {} : spec;
  if (typeof o !== 'object' || Array.isArray(o)) throw new TypeError('ironwall: llm.output must be an object, true or false');
  checkKeys(o, LLM_OUTPUT_KEYS, 'llm.output');
  const mode = o.mode || 'redact';
  if (!['monitor', 'redact', 'block', 'off'].includes(mode)) throw new TypeError('ironwall: llm.output.mode must be monitor, redact, block or off');
  if (mode === 'off') return null;
  return {
    mode,
    allowedImageHosts: (o.allowedImageHosts || []).map((h) => String(h).toLowerCase()),
    maxBytes: parseBytes(o.maxBytes === undefined ? '1mb' : o.maxBytes),
    stream: o.stream !== false,
    systemPrompt: o.systemPrompt === undefined ? null : String(o.systemPrompt),
    redactSecrets: o.redactSecrets !== false,
    minExfilLength: o.minExfilLength === undefined ? 32 : o.minExfilLength
  };
}

function resolveLlmConversation(spec) {
  if (!spec) return null;
  const c = spec === true ? {} : spec;
  if (typeof c !== 'object' || Array.isArray(c)) throw new TypeError('ironwall: llm.conversation must be an object or true');
  checkKeys(c, LLM_CONVERSATION_KEYS, 'llm.conversation');
  const action = c.action || 'block';
  if (!['block', 'monitor'].includes(action)) throw new TypeError('ironwall: llm.conversation.action must be block or monitor');
  return {
    header: (c.header || 'x-conversation-id').toLowerCase(),
    field: c.field === undefined ? 'conversation_id' : (c.field === null ? null : String(c.field).toLowerCase()),
    threshold: c.threshold === undefined ? 12 : llmNumber(c.threshold, 'llm.conversation.threshold'),
    halfLifeMs: parseDuration(c.halfLife, 600000),
    maxKeys: c.maxKeys === undefined ? 50000 : llmNumber(c.maxKeys, 'llm.conversation.maxKeys'),
    action
  };
}

/** Settings for the routes that pass user text to a language model. */
function resolveLlm(user) {
  const llm = section(user, 'llm', {
    routes: null, threshold: 6, action: 'block', fields: null,
    scanQuery: true, scanWebsocket: true, scanHeaders: false,
    maxStrings: 400, maxScanBytes: '256kb', aggregate: true, sanitize: true,
    conversation: false, maxInputTokens: 0, output: true
  });
  if (llm === null) return null;
  checkKeys(llm, LLM_KEYS, 'llm');
  if (!['block', 'monitor'].includes(llm.action)) throw new TypeError('ironwall: llm.action must be block or monitor');
  return {
    match: compileMatcher(llm.routes),
    threshold: llm.threshold,
    action: llm.action,
    fields: llm.fields ? new Set(llm.fields.map((f) => String(f).toLowerCase())) : null,
    scanQuery: llm.scanQuery !== false,
    scanWebsocket: llm.scanWebsocket !== false,
    scanHeaders: llm.scanHeaders === true,
    maxStrings: llm.maxStrings,
    maxScanBytes: parseBytes(llm.maxScanBytes),
    aggregate: llm.aggregate !== false,
    sanitize: llm.sanitize !== false,
    conversation: resolveLlmConversation(llm.conversation),
    maxInputTokens: llm.maxInputTokens || 0,
    output: resolveLlmOutput(llm.output)
  };
}

/** A number option outside the schema that checkNumbers walks. */
function llmNumber(v, where) {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) throw new TypeError('ironwall: ' + where + ' must be a number of 0 or more');
  return v;
}

/** Per-route overrides of the language-model settings. */
function resolveRouteLlm(spec, idx) {
  if (spec === false) return false;
  const o = spec === true ? {} : spec;
  if (typeof o !== 'object' || o === null || Array.isArray(o)) throw new TypeError('ironwall: routes[' + idx + '].llm must be an object, true or false');
  checkKeys(o, LLM_KEYS, 'routes[' + idx + '].llm');
  const out = {};
  // checkNumbers only walks the top-level schema, so these overrides are the one place a string
  // could reach a `<` comparison and silently switch the model guard off on that route.
  if (o.threshold !== undefined) out.threshold = llmNumber(o.threshold, 'routes[' + idx + '].llm.threshold');
  if (o.action !== undefined) {
    if (!['block', 'monitor'].includes(o.action)) throw new TypeError('ironwall: routes[' + idx + '].llm.action must be block or monitor');
    out.action = o.action;
  }
  if (o.fields !== undefined) out.fields = o.fields ? new Set(o.fields.map((f) => String(f).toLowerCase())) : null;
  if (o.scanQuery !== undefined) out.scanQuery = o.scanQuery !== false;
  if (o.scanWebsocket !== undefined) out.scanWebsocket = o.scanWebsocket !== false;
  if (o.scanHeaders !== undefined) out.scanHeaders = o.scanHeaders === true;
  if (o.maxStrings !== undefined) out.maxStrings = llmNumber(o.maxStrings, 'routes[' + idx + '].llm.maxStrings');
  if (o.maxScanBytes !== undefined) out.maxScanBytes = parseBytes(o.maxScanBytes);
  if (o.aggregate !== undefined) out.aggregate = o.aggregate !== false;
  if (o.sanitize !== undefined) out.sanitize = o.sanitize !== false;
  if (o.maxInputTokens !== undefined) out.maxInputTokens = o.maxInputTokens || 0;
  if (o.conversation !== undefined) out.conversation = resolveLlmConversation(o.conversation);
  if (o.output !== undefined) out.output = resolveLlmOutput(o.output);
  return out;
}

function resolveRoute(r, idx, base) {
  if (!r || typeof r !== 'object') throw new TypeError('ironwall: routes[' + idx + '] must be an object');
  checkKeys(r, ROUTE_KEYS, 'routes[' + idx + ']');
  if (r.path === undefined) throw new TypeError('ironwall: routes[' + idx + '].path is required');
  const out = { match: compileMatcher(r.path), index: idx, pattern: r.path };
  if (r.tier !== undefined) out.tier = normTier(r.tier, 'routes[' + idx + '].tier');
  // Whether the route is meant to be reachable without signing in: an answer only the team has.
  if (r.public !== undefined) out.public = r.public === true;
  // Who the route is for. People routes refuse programs that are not a named allowance (lib/modules/allow.js).
  if (r.audience !== undefined) {
    if (r.audience !== 'people' && r.audience !== 'programs') throw new TypeError('ironwall: routes[' + idx + '].audience must be "people" or "programs"');
    out.audience = r.audience;
  }
  if (r.dangerouslyAllowUnverifiedAutomation !== undefined) {
    if (typeof r.dangerouslyAllowUnverifiedAutomation !== 'boolean') throw new TypeError('ironwall: routes[' + idx + '].dangerouslyAllowUnverifiedAutomation must be true or false');
    // Where a mistake costs money there is no such thing as automation nobody can name.
    if (r.dangerouslyAllowUnverifiedAutomation && (out.tier === 'critical' || (out.tier === undefined && base.defaultTier === 'critical'))) {
      throw new TypeError('ironwall: routes[' + idx + '].dangerouslyAllowUnverifiedAutomation is not available on a critical route; name the client in allow.bots instead');
    }
    out.allowUnverified = r.dangerouslyAllowUnverifiedAutomation;
  }
  if (r.fromPreset === true) out.fromPreset = true;
  if (r.rules && r.rules.modes) {
    out.modes = new PatternTable();
    for (const key of Object.keys(r.rules.modes)) out.modes.set(key, normState(r.rules.modes[key], 'routes[' + idx + '].rules.modes["' + key + '"]'));
  }
  if (r.methods) out.methods = new Set(r.methods.map((m) => String(m).toUpperCase()));
  if (r.mode !== undefined) {
    if (!['block', 'monitor', 'off'].includes(r.mode)) throw new TypeError('ironwall: routes[' + idx + '].mode must be block, monitor or off');
    out.mode = r.mode;
  }
  if (r.sensitivity !== undefined) {
    if (!SENSITIVITY[r.sensitivity]) throw new TypeError('ironwall: routes[' + idx + '].sensitivity must be balanced, strict or paranoid');
    // A route can only be as sensitive as the rule set that was loaded; a higher level uses the global rule set with a lower threshold.
    out.blockScore = SENSITIVITY[r.sensitivity].blockScore;
  }
  out.skip = r.skip === true;
  const skipRules = new Set();
  if (r.rules && r.rules.disable) for (const d of r.rules.disable) skipRules.add(String(d).toLowerCase().replace(/\.\*$/, ''));
  if (r.allowHtml === true) for (const id of ['xss.html-tag', 'xss.dangerous-tag', 'xss.html-comment']) skipRules.add(id);
  out.skipRules = skipRules.size ? skipRules : null;
  if (r.rateLimit !== undefined) {
    if (r.rateLimit === false) out.rateLimit = false;
    else {
      // `|| 60` turned the strictest possible limit, 0, and every mistyped value into the default.
      const max = r.rateLimit.max === undefined ? 60 : r.rateLimit.max;
      if (typeof max !== 'number' || !Number.isFinite(max) || max < 0) throw new TypeError('ironwall: routes[' + idx + '].rateLimit.max must be a number of 0 or more');
      const by = r.rateLimit.by === undefined ? 'ip' : r.rateLimit.by;
      if (!['ip', 'user', 'key'].includes(by)) throw new TypeError('ironwall: routes[' + idx + '].rateLimit.by must be ip, user or key');
      out.rateLimit = { windowMs: parseDuration(r.rateLimit.window !== undefined ? r.rateLimit.window : r.rateLimit.windowMs, 60000), max, by };
    }
  }
  if (r.limits) {
    out.limits = {};
    if (r.limits.body !== undefined) out.limits.body = parseBytes(r.limits.body);
    if (r.limits.upload !== undefined) out.limits.upload = parseBytes(r.limits.upload);
  }
  if (r.denyKeys) out.denyKeys = new Set(r.denyKeys.map((k) => String(k).toLowerCase()));
  if (r.csrf !== undefined) out.csrf = r.csrf;
  if (r.llm !== undefined) out.llm = resolveRouteLlm(r.llm, idx);
  if (r.graphql !== undefined) out.graphql = r.graphql;
  return out;
}

/**
 * Resolve routes declared after the firewall was created (route annotations).
 * @returns {object[]} entries ready for cfg.routes; `index` continues after the existing ones
 */
function resolveRoutes(cfg, routes) {
  return layers.routeList(routes).map((r, i) => resolveRoute(r, cfg.routes.length + i, cfg));
}

/** Mark options as loaded from `file`, so that keys written out in it are reported. */
function fromFile(options, file) {
  if (options !== null && typeof options === 'object') Object.defineProperty(options, CONFIG_FILE, { value: String(file), enumerable: false, configurable: true });
  return options;
}

function without(obj, keys) {
  const out = {};
  for (const k of Object.keys(obj)) if (!keys.includes(k)) out[k] = obj[k];
  return out;
}

/** One install, many projects: the shared options with the selected project's over them. */
function selectProject(user, allowed) {
  if (user.project !== undefined && (typeof user.project !== 'string' || user.project.length === 0 || user.project.length > 100)) throw new TypeError('ironwall: project must be the name of a project');
  if (user.projects === undefined) return { options: user, name: user.project === undefined ? null : user.project };
  if (!isPlain(user.projects) || Object.keys(user.projects).length === 0) throw new TypeError('ironwall: projects must be an object of project name to options');
  const name = user.project !== undefined ? user.project : process.env.IRONWALL_PROJECT;
  if (typeof name !== 'string' || !hasOwn(user.projects, name)) {
    throw new TypeError('ironwall: projects is set, so project (or IRONWALL_PROJECT) must name one of: ' + Object.keys(user.projects).join(', '));
  }
  const own = user.projects[name];
  if (!isPlain(own)) throw new TypeError('ironwall: projects.' + name + ' must be an options object');
  const inner = new Set(allowed);
  inner.delete('projects');
  inner.delete('project');
  checkKeys(own, inner, 'projects.' + name);
  const options = merge(without(user, ['projects', 'project']), own);
  // The first matching route decides: the project's own routes before the shared ones.
  if (own.routes !== undefined && user.routes !== undefined) options.routes = layers.routeList(own.routes).concat(layers.routeList(user.routes));
  return { options, name };
}

function matchesEverything(match) {
  if (match === null || match === undefined) return false;
  for (const p of PROBE_PATHS) {
    let hit = false;
    try { hit = match(p, p) === true; } catch (_) { hit = false; }
    if (!hit) return false;
  }
  return true;
}

/** The setting that leaves every request uninspected or unrefused, or null. */
function disabledBy(cfg) {
  if (cfg.mode !== 'block') return 'mode: "' + cfg.mode + '"';
  if (matchesEverything(cfg.skip)) return 'skip (it matches every path)';
  for (const r of cfg.routes) {
    if (r.fromPreset === true || !matchesEverything(r.match)) continue;
    // A route that names every method configured covers the whole application just as a route
    // with no method list does, so it cannot buy its way past this check by listing them.
    if (r.methods !== undefined && ![...cfg.methods].every((m) => r.methods.has(m))) continue;
    if (r.skip) return 'routes[' + r.index + '].skip (the route matches every path)';
    if (r.mode !== undefined && r.mode !== 'block') return 'routes[' + r.index + '].mode: "' + r.mode + '" (the route matches every path)';
    break;
  }
  return null;
}

/** dangerouslyDisable: { reason, owner, until } - the only way past the production guard, for a day at most. */
function resolveDisable(spec, now) {
  if (spec === undefined || spec === null) return null;
  if (!isPlain(spec)) throw new TypeError('ironwall: dangerouslyDisable must be an object { reason, owner, until }');
  checkKeys(spec, new Set(['reason', 'owner', 'until']), 'dangerouslyDisable');
  const reason = layers.text(spec.reason, 'dangerouslyDisable.reason');
  const owner = layers.text(spec.owner, 'dangerouslyDisable.owner');
  const until = layers.parseDate(spec.until, 'dangerouslyDisable.until');
  if (until > now + DAY_MS) throw new TypeError('ironwall: dangerouslyDisable.until must be at most 24 hours ahead');
  return { reason, owner, until };
}

/** A trustProxy range so wide that it is the internet rather than a proxy. */
function widerThanAProxy(spec) {
  if (spec === true) return true;
  for (const item of Array.isArray(spec) ? spec : [spec]) {
    if (typeof item !== 'string') continue;
    const slash = item.indexOf('/');
    if (slash === -1) continue;
    const bits = Number(item.slice(slash + 1));
    if (Number.isInteger(bits) && bits < (item.indexOf(':') === -1 ? 8 : 16)) return true;
  }
  return false;
}

/**
 * Settings that are valid one by one and unsafe together. Each names the option to change.
 * `fatal` ones stop a strict production start (CORE-09); elsewhere they are warnings.
 */
function insecure(cfg, user) {
  const out = [];
  const add = (code, option, fatal, message) => out.push({ code, option, fatal, message });
  const critical = cfg.defaultTier === 'critical' || cfg.routes.some((r) => r.tier === 'critical');
  if (cfg.failOpen === 'always' && critical) {
    add('failopen.critical', 'failOpen', true, 'failOpen: "always" lets a request through on a critical route when a check cannot run. Use failOpen: true, which fails closed there.');
  }
  const counted = cfg.rateLimit !== null || cfg.authLimit !== null || cfg.ban !== null;
  if (widerThanAProxy(user.trustProxy) && !cfg.requireProxy && counted) {
    add('proxy.any', 'trustProxy', true, 'trustProxy believes the forwarding header of any sender, so a client chooses the address its rate limits and bans are counted under. Name the proxy ranges, or set requireProxy with them.');
  }
  if (cfg.csrf === null && cfg.cookies !== null) {
    add('csrf.off', 'csrf', true, 'csrf is off while cookies are handled. If anybody signs in with a cookie, another site can act for them. Leave csrf on: requests without a cookie or an Authorization header are never checked.');
  }
  if (cfg.mode !== 'block') {
    add('mode.not-blocking', 'mode', false, 'mode is "' + cfg.mode + '": nothing is refused.');
  }
  if (cfg.allowlist.size !== 0 && cfg.trustProxy.any) {
    add('allowlist.spoofable', 'allowlist', true, 'allowlist bypasses every check for addresses that, with trustProxy: true, any sender can claim to have.');
  }
  if (cfg.limitPrivate && cfg.trustProxy.set === null && !cfg.trustProxy.any) {
    add('private.limit', 'privateAddresses', false, 'private addresses are limited and banned like clients, and trustProxy names no proxy. A load balancer at a private address would be limited as one client for everybody behind it.');
  }
  if (cfg.methodOverride === 'allow') {
    add('method-override.allow', 'methodOverride', true, 'methodOverride: "allow" lets a header turn a POST into a DELETE after the method was checked. Use "strip".');
  }
  if (cfg.rateLimit === null && cfg.authLimit === null) {
    add('limits.none', 'rateLimit', true, 'rateLimit and authLimit are both off: nothing bounds password guessing or request floods.');
  }
  if (cfg.production && cfg.graphql !== null && cfg.graphql.introspection === true) {
    add('graphql.introspection', 'graphql.introspection', true, 'graphql.introspection is on in production: the whole schema is handed to anyone who asks. Use "auto".');
  }
  if (cfg.production && cfg.response.exposeReasonSetting === true) {
    add('response.expose-reason', 'response.exposeReason', true, 'response.exposeReason is on in production: every refusal tells the sender which rule to work around. Use "auto".');
  }
  if (cfg.production && cfg.cookies !== null && cfg.cookies.secure === false) {
    add('cookies.insecure', 'cookies.secure', true, 'cookies.secure is off in production: session cookies can travel over plain HTTP.');
  }
  if (cfg.production && !cfg.secretFromUser) {
    add('secret.random', 'secret', false, 'no secret is set, so one was made up for this process. Challenge passes and signed requests do not survive a restart or reach a second instance. Set IRONWALL_SECRET (32 characters or more).');
  }
  return out;
}

/** Type and range of every numeric option, from the same table the layers are compared with. */
function checkNumbers(user) {
  for (const key of Object.keys(layers.SCHEMA)) {
    const kind = layers.SCHEMA[key];
    if (kind[0] !== 'max' && kind[0] !== 'min' && kind[0] !== 'neutral') continue;
    const paths = key === 'limits.*'
      ? Object.keys(DEFAULTS.limits).filter((k) => layers.SCHEMA['limits.' + k] === undefined).map((k) => ['limits', k])
      : (key.indexOf('*') === -1 ? [key.split('.')] : []);
    for (const segs of paths) {
      const v = layers.lookup(user, segs);
      if (v === undefined) continue;
      if ((v === null || v === false) && (kind[2] === true || DEFAULTS[segs[0]] === undefined || layers.lookup(DEFAULTS, segs) === null)) continue;
      if (kind[1] === 'b') parseBytes(v);
      else if (kind[1] === 'd') parseDuration(v);
      else if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) throw new TypeError('ironwall: ' + segs.join('.') + ' must be a number of 0 or more');
    }
  }
}

/**
 * @param {object} [user] options as documented in docs/CONFIGURATION.md
 * @param {object} [meta] { file } when the options were loaded from a configuration file
 * @returns {object} validated, fully-populated configuration
 */
function resolveConfig(user, meta) {
  user = user || {};
  if (typeof user !== 'object' || Array.isArray(user)) throw new TypeError('ironwall: options must be an object');
  const now = Date.now();
  const warnings = [];
  const configFile = meta !== undefined && meta !== null && typeof meta.file === 'string' ? meta.file : (typeof user[CONFIG_FILE] === 'string' ? user[CONFIG_FILE] : null);
  const moduleNames = Modules.names();
  const allowed = new Set(TOP_LEVEL);
  for (const name of moduleNames) allowed.add(name);
  checkKeys(user, allowed, '');

  // ---- layers ----------------------------------------------------------------------------------
  const selected = selectProject(user, allowed);
  const own = layers.migrate(selected.options, warnings, '');
  // The platform names the policy in the environment, the project in its options: when both do, they must agree.
  const envPolicy = process.env.IRONWALL_POLICY;
  if (own.policyFile !== undefined && typeof own.policyFile !== 'string') throw new TypeError('ironwall: policyFile must be a path to a JSON file');
  if (own.policyFile !== undefined && envPolicy !== undefined && envPolicy !== '' && require('node:path').resolve(envPolicy) !== require('node:path').resolve(own.policyFile)) {
    throw new TypeError('ironwall: policyFile and IRONWALL_POLICY name different organisation policies');
  }
  const policyPath = own.policyFile !== undefined ? own.policyFile : (envPolicy === '' ? undefined : envPolicy);
  let policy = null;
  if (policyPath !== undefined) {
    policy = layers.loadPolicy(policyPath);
    const inPolicy = new Set(allowed);
    for (const k of ['policyFile', 'projects', 'project', 'exceptions', 'dangerouslyDisable']) inPolicy.delete(k);
    checkKeys(policy.options, inPolicy, 'organisation policy');
    policy.options = layers.migrate(policy.options, warnings, 'organisation policy: ');
  }
  for (const [layer, file] of [[own, configFile], [policy === null ? {} : policy.options, policy === null ? null : policy.file]]) {
    for (const segs of SECRET_OPTIONS) layers.secretValue(layers.lookup(layer, segs), segs.join('.'), { file, warnings });
  }
  const layered = layers.compose({ project: own, policy, now });
  user = layered.options;
  for (const e of layered.expired) {
    warnings.push({ code: 'exception.expired', message: 'the exception for ' + e.path + ' (owner ' + e.owner + ') expired on ' + new Date(e.expires).toISOString().slice(0, 10) + ' and no longer approves anything.' });
  }
  if (user.environment !== undefined && (typeof user.environment !== 'string' || !/^[a-z][a-z0-9_-]{0,31}$/.test(user.environment))) throw new TypeError('ironwall: environment must be a short lower-case name such as "staging"');
  if (user.strict !== undefined && typeof user.strict !== 'boolean') throw new TypeError('ironwall: strict must be true or false');

  const mode = user.mode === undefined ? 'block' : user.mode;
  if (!['block', 'monitor', 'off'].includes(mode)) throw new TypeError('ironwall: mode must be "block", "monitor" or "off"');
  const sensitivity = user.sensitivity === undefined ? 'strict' : user.sensitivity;
  if (!SENSITIVITY[sensitivity]) throw new TypeError('ironwall: sensitivity must be "balanced", "strict" or "paranoid"');
  const sens = SENSITIVITY[sensitivity];
  const strict = sens.level >= 2;

  const cfg = { mode, sensitivity, level: sens.level, blockScore: sens.blockScore, totalBlockScore: sens.blockScore * 2 };

  // ---- who is the client -------------------------------------------------------------------
  const proxy = proxySet(user.trustProxy);
  cfg.trustProxy = proxy;
  cfg.clientIpHeader = (user.clientIpHeader || (proxy.preset === 'cloudflare' ? 'cf-connecting-ip' : 'x-forwarded-for')).toLowerCase();
  cfg.requireProxy = user.requireProxy === true;
  if (cfg.requireProxy && !proxy.set) throw new TypeError('ironwall: requireProxy needs trustProxy set to the proxy address ranges (for example "cloudflare")');
  if (user.originSecret) {
    const os = user.originSecret;
    const osValue = layers.secretValue(os.value, 'originSecret.value', null);
    if (typeof os.header !== 'string' || typeof osValue !== 'string' || osValue.length < 16) throw new TypeError('ironwall: originSecret needs { header, value } with a value of at least 16 characters');
    cfg.originSecret = { header: os.header.toLowerCase(), value: osValue };
  } else cfg.originSecret = null;
  // The names this application answers to, and every check that needs them. A team gives them
  // once; what is derived from them is only used where the user named nothing of their own.
  cfg.domains = domainList(user.domains);
  if (user.allowedHosts && user.allowedHosts.length) {
    cfg.allowedHosts = compileHostMatcher(user.allowedHosts);
  } else if (cfg.domains.length !== 0) {
    // The names given, and www. of each: a list that refuses www.example.com when it was handed
    // example.com is a 421 nobody expects. Every other subdomain has to be named - a team that
    // means all of them writes "*.example.com", and one that does not keeps a dangling
    // old.example.com pointed at somebody else's bucket out of its own links and cache keys.
    const hosts = [];
    for (const d of cfg.domains) { hosts.push(d); if (!d.startsWith('*.') && !d.startsWith('www.')) hosts.push('www.' + d); }
    cfg.allowedHosts = compileHostMatcher(hosts);
  } else cfg.allowedHosts = null;
  // An allowlist entry bypasses every check, so it has an owner and an end date: { address, owner, expires }.
  // A plain address is the version 1 form: it still works, and is reported as a bypass nobody reviews.
  cfg.allowlistEntries = [];
  if (user.allowlist !== undefined && user.allowlist !== null && !Array.isArray(user.allowlist)) throw new TypeError('ironwall: allowlist must be an array');
  for (const [i, entry] of (user.allowlist || []).entries()) {
    if (!isPlain(entry)) { cfg.allowlistEntries.push({ address: String(entry), owner: '', reason: '', expires: Infinity }); continue; }
    checkKeys(entry, new Set(['address', 'cidr', 'owner', 'expires', 'reason']), 'allowlist[' + i + ']');
    const address = entry.address !== undefined ? entry.address : entry.cidr;
    if (typeof address !== 'string') throw new TypeError('ironwall: allowlist[' + i + '].address must be an address or a range');
    const item = { address, owner: layers.text(entry.owner, 'allowlist[' + i + '].owner'), reason: entry.reason === undefined ? '' : layers.text(entry.reason, 'allowlist[' + i + '].reason'), expires: layers.parseDate(entry.expires, 'allowlist[' + i + '].expires') };
    cfg.allowlistEntries.push(item);
    if (item.expires <= now) warnings.push({ code: 'allowlist.expired', message: 'the allowlist entry ' + address + ' (owner ' + item.owner + ') expired on ' + new Date(item.expires).toISOString().slice(0, 10) + ' and is no longer honoured.' });
  }
  // Every entry is parsed, expired or not, so that a mistyped address is found at startup.
  // Only the entries that are still in date go into the set the guard consults.
  cfg.allowlist = new CidrSet(cfg.allowlistEntries.filter((e) => e.expires > now).map((e) => e.address));
  // The ones with an end date are kept apart as well, because a process that has been up for a
  // month would otherwise keep honouring an entry that expired on its second day.
  cfg.allowlistExpiring = cfg.allowlistEntries.filter((e) => Number.isFinite(e.expires) && e.expires > now)
    .map((e) => ({ set: new CidrSet([e.address]), expires: e.expires }));
  cfg.blocklist = new CidrSet(user.blocklist || []);

  // ---- limits ------------------------------------------------------------------------------------
  // `limits` is a set of bounds, not a switch: `limits: false` used to leave every field
  // undefined, so the body size, JSON depth, parameter count and inspection budget comparisons
  // all became false and the firewall buffered and parsed whatever arrived.
  if (user.limits === false || user.limits === null) throw new TypeError('ironwall: limits cannot be switched off; raise the individual limits instead');
  const L = section(user, 'limits', DEFAULTS.limits);
  cfg.limits = {
    url: L.url, pathSegments: L.pathSegments, headers: L.headers, headerValue: L.headerValue, cookies: L.cookies, params: L.params,
    body: parseBytes(L.body), upload: parseBytes(L.upload), field: parseBytes(L.field), jsonDepth: L.jsonDepth, jsonKeys: L.jsonKeys,
    multipartParts: L.multipartParts, files: L.files, fieldNameLength: L.fieldNameLength, fieldNesting: L.fieldNesting,
    arrayIndex: L.arrayIndex, rangeParts: L.rangeParts, inspectMs: L.inspectMs, bodyTimeoutMs: parseDuration(L.bodyTimeout)
  };

  cfg.methods = new Set((user.methods || DEFAULTS.methods).map((m) => String(m).toUpperCase()));
  cfg.allowGetBody = user.allowGetBody === undefined ? !strict : user.allowGetBody === true;
  cfg.methodOverride = user.methodOverride || 'strip';
  if (!['strip', 'allow', 'block'].includes(cfg.methodOverride)) throw new TypeError('ironwall: methodOverride must be strip, allow or block');
  // No Node application routes on x-original-url or x-rewrite-url; they are an IIS and ASP.NET
  // convention that reverse proxies pass through untouched, which is how they became an access
  // control bypass. They are removed from every request, not only from untrusted peers.
  cfg.rewriteHeaders = user.rewriteHeaders || 'strip';
  if (!['strip', 'allow', 'block'].includes(cfg.rewriteHeaders)) throw new TypeError('ironwall: rewriteHeaders must be strip, allow or block');
  // A client that names the host it wants links built for is poisoning password-reset mail and
  // shared caches. Only a proxy may set these, so they survive only from a trusted peer.
  cfg.forwardedHost = user.forwardedHost || 'strip';
  if (!['strip', 'allow', 'block'].includes(cfg.forwardedHost)) throw new TypeError('ironwall: forwardedHost must be strip, allow or block');
  cfg.charsets = new Set((user.charsets || DEFAULTS.charsets).map((c) => String(c).toLowerCase()));
  cfg.contentEncodings = new Set((user.contentEncodings || DEFAULTS.contentEncodings).map((c) => String(c).toLowerCase()));
  cfg.inspectHeaders = user.inspectHeaders !== false;
  cfg.emptyUserAgent = user.emptyUserAgent || 'allow';
  if (!['allow', 'block'].includes(cfg.emptyUserAgent)) throw new TypeError('ironwall: emptyUserAgent must be allow or block');
  cfg.jwt = user.jwt !== false;

  // ---- rules ---------------------------------------------------------------------------------------
  const rules = user.rules || {};
  checkKeys(rules, new Set(['disable', 'extra', 'modes']), 'rules');
  cfg.rules = { disable: rules.disable || [], extra: rules.extra || [] };
  // rules.modes: { 'csrf.*': 'learn', 'key.brand-guess': 'block' } - the state of a rule or a family
  if (rules.modes !== undefined && (rules.modes === null || typeof rules.modes !== 'object' || Array.isArray(rules.modes))) throw new TypeError('ironwall: rules.modes must be an object of rule id to state');
  cfg.ruleModes = rules.modes || {};
  for (const key of Object.keys(cfg.ruleModes)) normState(cfg.ruleModes[key], 'rules.modes["' + key + '"]');

  // ---- policy ---------------------------------------------------------------------------------------
  // A route nobody has classified is treated as sensitive: wrong in the safe direction.
  cfg.defaultTier = user.defaultTier === undefined ? 'sensitive' : normTier(user.defaultTier, 'defaultTier');
  if (user.score !== undefined) {
    if (user.score === null || typeof user.score !== 'object') throw new TypeError('ironwall: score must be an object');
    checkKeys(user.score, new Set(['thresholds']), 'score');
    const th = user.score.thresholds || {};
    for (const tier of Object.keys(th)) {
      normTier(tier, 'score.thresholds key');
      checkKeys(th[tier], new Set(['guard', 'block']), 'score.thresholds.' + tier);
      for (const k of Object.keys(th[tier])) {
        if (typeof th[tier][k] !== 'number' || th[tier][k] < 1 || th[tier][k] > 100) throw new TypeError('ironwall: score.thresholds.' + tier + '.' + k + ' must be a number from 1 to 100');
      }
    }
    cfg.score = { thresholds: th };
  } else cfg.score = null;
  if (user.stepUp !== undefined && typeof user.stepUp !== 'function') throw new TypeError('ironwall: stepUp must be a function (req, res, finding) returning true, false or undefined');
  cfg.stepUp = user.stepUp || null;
  if (user.identify !== undefined && typeof user.identify !== 'function') throw new TypeError('ironwall: identify must be a function (req) returning { user, tenant, plan, verified } or null');
  cfg.identify = user.identify || null;
  cfg.underAttack = user.underAttack === true;
  // What every rate limit is multiplied by. 1 normally, 0.5 under attack; the limits module reads it
  // per request, and the emergency switch (lib/core/emergency.js) changes it at run time.
  cfg.pressure = cfg.underAttack ? 0.5 : 1;
  // Safe start is the default: a rule that needs knowledge of the application learns and never
  // refuses. `strict` is the team saying its decisions are closed. Which decisions are still open
  // is each module's knowledge, so each module reads cfg.strict and answers for its own; nothing
  // is checked here beyond the type.
  cfg.strict = user.strict === true;
  // The deployment's own secret: challenge tokens, fingerprint salts and signed links depend on it,
  // so that reading this package's source tells an attacker nothing about a particular installation.
  const secret = user.secret !== undefined ? layers.secretValue(user.secret, 'secret', null) : process.env.IRONWALL_SECRET;
  if (secret !== undefined && (typeof secret !== 'string' || secret.length < 32)) throw new TypeError('ironwall: secret (or IRONWALL_SECRET) must be a string of at least 32 characters');
  cfg.secret = Buffer.from(secret !== undefined ? secret : require('node:crypto').randomBytes(32).toString('hex'));
  cfg.secretFromUser = secret !== undefined;
  cfg.moduleOptions = {};
  for (const name of moduleNames) if (user[name] !== undefined) cfg.moduleOptions[name] = user[name];
  // "No allowances" is the default. The allow module also carries the emergency switch and the
  // expiry of bypasses, which nobody means to switch off with it.
  if (cfg.moduleOptions.allow === false) cfg.moduleOptions.allow = {};

  // ---- rate limits ------------------------------------------------------------------------------------
  const rl = section(user, 'rateLimit', DEFAULTS.rateLimit);
  cfg.rateLimit = rl ? { windowMs: parseDuration(rl.window), max: rl.max } : null;

  const al = section(user, 'authLimit', DEFAULTS.authLimit);
  cfg.authLimit = al ? {
    match: compileMatcher(al.paths), windowMs: parseDuration(al.window), max: al.max, attempts: al.attempts || 0,
    failureStatuses: new Set(al.failureStatuses), accountFields: new Set(al.accountFields.map((f) => String(f).toLowerCase())), accountMax: al.accountMax || 0
  } : null;
  if (cfg.authLimit !== null && cfg.authLimit.match === null) throw new TypeError('ironwall: authLimit.paths must not be empty (use authLimit: false to turn it off)');

  const pl = section(user, 'probeLimit', DEFAULTS.probeLimit);
  cfg.probeLimit = pl ? { windowMs: parseDuration(pl.window), notFound: pl.notFound, denied: pl.denied, strikes: pl.strikes } : null;

  const ban = section(user, 'ban', DEFAULTS.ban);
  cfg.ban = ban ? { strikeLimit: ban.strikeLimit, halfLifeMs: parseDuration(ban.halfLife), durationsMs: ban.durations.map((d) => parseDuration(d)), banPrivate: ban.banPrivate === true, maxTracked: ban.maxTracked } : null;

  // Private and loopback addresses are normally a proxy, a load balancer or an internal service. Counting them
  // like a client would limit or ban everybody behind them at once, so by default they are left alone.
  const pa = user.privateAddresses === undefined ? 'exempt' : user.privateAddresses;
  if (pa !== 'exempt' && pa !== 'limit') throw new TypeError('ironwall: privateAddresses must be "exempt" or "limit"');
  cfg.limitPrivate = pa === 'limit' || (cfg.ban !== null && cfg.ban.banPrivate);

  const sc = section(user, 'scanner', DEFAULTS.scanner);
  cfg.scanner = sc ? { paths: sc.paths !== false, userAgents: sc.userAgents !== false, scriptExt: compileExtensions(sc.extensions), allow: compileMatcher(sc.allowPaths) } : null;

  // Declared AI crawlers: let them in, rate-limit them, or refuse them. A crawler that lies
  // about its user agent is unaffected either way; this is a policy switch, not a defence.
  // It starts at "limit", which leaves a declared crawler reading the site at a pace a person
  // could not keep up: 'allow' turns it off, 'block' refuses them.
  const ac = user.aiCrawlers === undefined ? DEFAULTS.aiCrawlers : user.aiCrawlers;
  const acObj = typeof ac === 'string' ? { mode: ac } : ac;
  if (acObj === null || typeof acObj !== 'object' || Array.isArray(acObj)) throw new TypeError('ironwall: aiCrawlers must be allow, limit, block or an object');
  checkKeys(acObj, new Set(['mode', 'window', 'max', 'allow']), 'aiCrawlers');
  const acMode = acObj.mode || DEFAULTS.aiCrawlers.mode;
  if (!['allow', 'limit', 'block'].includes(acMode)) throw new TypeError('ironwall: aiCrawlers.mode must be allow, limit or block');
  cfg.aiCrawlers = {
    mode: acMode,
    windowMs: parseDuration(acObj.window, 60000),
    max: acObj.max === undefined ? 30 : acObj.max,
    allow: new Set((acObj.allow || []).map((n) => String(n).toLowerCase()))
  };

  // ---- browser-side ---------------------------------------------------------------------------------------
  const csrf = section(user, 'csrf', DEFAULTS.csrf);
  if (csrf) {
    if (!['auto', 'strict', 'token', 'off'].includes(csrf.mode)) throw new TypeError('ironwall: csrf.mode must be auto, strict, token or off');
    const origins = new Set();
    const hostPatterns = [];
    // The application's own names are trusted origins: one site served under two of them posts
    // to itself, and the Host comparison alone would call that cross-site.
    for (const o of csrf.trustedOrigins.concat(cfg.domains)) {
      const s = String(o).toLowerCase().replace(/\/$/, '');
      if (s.includes('://')) origins.add(s); else hostPatterns.push(s);
    }
    let token = null;
    if (csrf.token || csrf.mode === 'token') {
      const t = csrf.token === true || csrf.token === undefined || csrf.token === false ? {} : csrf.token;
      if (typeof t !== 'object' || t === null || Array.isArray(t)) throw new TypeError('ironwall: csrf.token must be an object or true');
      checkKeys(t, new Set(['cookie', 'header', 'field', 'ttl', 'secret']), 'csrf.token');
      const tokenSecret = t.secret === undefined ? undefined : layers.secretValue(t.secret, 'csrf.token.secret', null);
      if (tokenSecret !== undefined && (typeof tokenSecret !== 'string' || tokenSecret.length < 16)) throw new TypeError('ironwall: csrf.token.secret must be at least 16 characters');
      token = {
        cookie: t.cookie || 'ironwall.csrf',
        header: (t.header || 'x-csrf-token').toLowerCase(),
        field: t.field || '_csrf',
        ttlMs: parseDuration(t.ttl, 43200000),
        secret: Buffer.from(tokenSecret || require('node:crypto').randomBytes(32).toString('hex'))
      };
    }
    cfg.csrf = csrf.mode === 'off' ? null : {
      mode: csrf.mode, origins, hostMatch: hostPatterns.length ? compileHostMatcher(hostPatterns) : null,
      exclude: compileMatcher(csrf.exclude), sameSite: csrf.sameSite, referer: csrf.referer !== false, token
    };
  } else cfg.csrf = null;

  const hd = section(user, 'headers', DEFAULTS.headers);
  cfg.headers = hd;

  const ck = section(user, 'cookies', { secure: true, sameSite: 'Lax', httpOnly: strict ? 'session' : false });
  cfg.cookies = ck;

  cfg.leakGuard = user.leakGuard !== false;
  cfg.cacheDeception = user.cacheDeception !== false;
  // Where a redirect built from request input may point. Without the site's own names only the
  // evasive forms can be told apart from an ordinary link; with them, anywhere but the site and
  // the hosts the team named is a phishing link wearing this application's address.
  cfg.openRedirect = user.openRedirect === undefined ? (cfg.domains.length !== 0 ? 'strict' : 'evasive') : user.openRedirect;
  if (!['evasive', 'strict', 'off'].includes(cfg.openRedirect)) throw new TypeError('ironwall: openRedirect must be evasive, strict or off');
  const redirectHosts = (user.allowedRedirectHosts || []).concat(cfg.domains);
  cfg.allowedRedirectHosts = redirectHosts.length ? compileHostMatcher(redirectHosts) : null;
  cfg.protoCanary = user.protoCanary !== false;

  // ---- content-specific -----------------------------------------------------------------------------------------
  const gq = section(user, 'graphql', DEFAULTS.graphql);
  if (gq && !['auto', true, false].includes(gq.introspection)) throw new TypeError('ironwall: graphql.introspection must be "auto", true or false');
  cfg.graphql = gq ? Object.assign({}, gq, { match: compileMatcher(gq.paths), maxVariableBytes: parseBytes(gq.maxVariableBytes) }) : null;

  cfg.llm = resolveLlm(user);

  const up = section(user, 'uploads', DEFAULTS.uploads);
  cfg.uploads = up ? {
    blockExtensions: new Set(up.blockExtensions.map((e) => String(e).toLowerCase().replace(/^\./, ''))),
    strictMultipart: up.strictMultipart !== false,
    allowCompressed: up.allowCompressed === true,
    scanContent: up.scanContent !== false,
    // The window of every file part that its contents are judged from, and how many parts of one
    // request are held at a time. lib/privacy/files.js reads these.
    scan: {
      headBytes: parseBytes(up.scanBytes), tailBytes: parseBytes(up.scanBytes),
      maxBufferedFiles: up.maxScannedFiles, maxArchiveEntries: up.maxArchiveEntries, bombRatio: up.archiveBombRatio
    }
  } : { blockExtensions: new Set(), strictMultipart: false, allowCompressed: true, scanContent: false, scan: null };

  const ws = section(user, 'websocket', DEFAULTS.websocket);
  // A socket opened from another of the application's own names is not cross-site.
  const wsOrigins = ws === null ? null : (ws.origins !== null && ws.origins !== undefined ? ws.origins : (cfg.domains.length !== 0 ? cfg.domains : null));
  cfg.websocket = ws ? {
    originSet: wsOrigins ? new Set(wsOrigins.filter((o) => String(o).includes('://')).map((o) => String(o).toLowerCase().replace(/\/$/, ''))) : null,
    originHosts: wsOrigins && wsOrigins.some((o) => !String(o).includes('://')) ? compileHostMatcher(wsOrigins.filter((o) => !String(o).includes('://'))) : null,
    requireOrigin: ws.requireOrigin === true, maxMessageBytes: parseBytes(ws.maxMessageBytes), messages: ws.messages, windowMs: parseDuration(ws.window),
    maxConnectionsPerIp: ws.maxConnectionsPerIp, inspect: ws.inspect !== false
  } : null;

  const sv = section(user, 'server', DEFAULTS.server);
  const optDuration = (v) => (v === null || v === undefined ? null : parseDuration(v));
  cfg.server = sv ? {
    headersTimeoutMs: optDuration(sv.headersTimeout), requestTimeoutMs: optDuration(sv.requestTimeout), keepAliveTimeoutMs: optDuration(sv.keepAliveTimeout),
    maxRequestsPerSocket: sv.maxRequestsPerSocket === undefined ? null : sv.maxRequestsPerSocket,
    maxConnectionsPerIp: sv.maxConnectionsPerIp || 0, http2ResetBudget: sv.http2ResetBudget || 0, http2ResetWindowMs: parseDuration(sv.http2ResetWindow)
  } : null;

  // ---- routing -------------------------------------------------------------------------------------------------------
  cfg.skip = compileMatcher(user.skip);
  cfg.routes = layers.routeList(user.routes).map((r, i) => resolveRoute(r, i, cfg));

  // ---- output ----------------------------------------------------------------------------------------------------------
  const resp = section(user, 'response', DEFAULTS.response) || Object.assign({}, DEFAULTS.response);
  if (resp.exposeReason !== true && resp.exposeReason !== false && resp.exposeReason !== 'auto') throw new TypeError('ironwall: response.exposeReason must be true, false or "auto"');
  if (resp.contact !== null && (typeof resp.contact !== 'string' || resp.contact.length > 200)) throw new TypeError('ironwall: response.contact must be a string of at most 200 characters, or null');
  if (resp.format !== 'auto' && resp.format !== 'json') throw new TypeError('ironwall: response.format must be "auto" or "json"');
  // 'auto' tells the client which rule fired everywhere but in production, the convention graphql.introspection uses.
  resp.exposeReasonSetting = resp.exposeReason;
  resp.exposeReason = resp.exposeReason === 'auto' ? process.env.NODE_ENV !== 'production' : resp.exposeReason;
  cfg.response = resp;
  if (user.onBlock !== undefined && typeof user.onBlock !== 'function') throw new TypeError('ironwall: onBlock must be a function');
  cfg.onBlock = user.onBlock || null;
  cfg.log = user.log === undefined ? 'default' : user.log;
  if (cfg.log !== 'default' && cfg.log !== false && typeof cfg.log !== 'function') throw new TypeError('ironwall: log must be a function or false');
  // true: a check that fails lets the request through, except on critical routes. 'always': there too.
  if (user.failOpen !== undefined && user.failOpen !== true && user.failOpen !== false && user.failOpen !== 'always') throw new TypeError('ironwall: failOpen must be true, false or "always"');
  cfg.failOpen = user.failOpen === undefined ? true : user.failOpen;
  cfg.rejectionHook = user.rejectionHook !== false;
  cfg.runtime = resolveRuntime(user.runtime);
  checkNumbers(user);

  // ---- what this configuration is, and what it gave up ---------------------------------------------------------------------
  cfg.configVersion = layers.CONFIG_VERSION;
  cfg.configFile = configFile;
  cfg.policyFile = layered.policyFile;
  cfg.preset = layered.preset;
  cfg.project = selected.name;
  cfg.environment = user.environment !== undefined ? user.environment : (process.env.NODE_ENV || 'development');
  // Either source saying "production" is enough: an option cannot talk the guard out of it.
  cfg.production = process.env.NODE_ENV === 'production' || user.environment === 'production';
  cfg.exceptions = layered.exceptions;
  cfg.loosened = layered.loosened;
  cfg.warnings = warnings;

  // No environment variable switches protection off or changes its mode. One that looks as if it should is said so.
  for (const name of Object.keys(process.env)) {
    if (name.charCodeAt(0) === 73 && ENV_SWITCH.test(name)) {
      warnings.push({ code: 'env.ignored', message: name + ' is set and is ignored: no environment variable switches ironwall off or changes its mode. Use the options, or "ironwall emergency monitor-only" for a time-limited switch.' });
    }
  }

  // The production guard: one option does not leave production unprotected.
  cfg.disable = resolveDisable(user.dangerouslyDisable, now);
  const disabled = disabledBy(cfg);
  if (cfg.disable !== null && cfg.disable.until <= now) {
    if (disabled !== null && cfg.production) throw new TypeError('ironwall: dangerouslyDisable.until has passed, so ' + disabled + ' is refused in production. Remove both.');
    warnings.push({ code: 'dangerously-disable.expired', message: 'dangerouslyDisable.until has passed; remove it.' });
    cfg.disable = null;
  }
  if (disabled !== null && cfg.production && cfg.disable === null) {
    throw new TypeError('ironwall: ' + disabled + ' is refused in production: one setting may not leave production unprotected. ' +
      'For a time-limited drop to watching only, run "ironwall emergency monitor-only --minutes 30 --reason ... --approver ...". ' +
      'To start like this all the same, add dangerouslyDisable: { reason, owner, until } with until at most 24 hours ahead.');
  }
  if (cfg.disable !== null) {
    if (disabled === null) {
      warnings.push({ code: 'dangerously-disable.unused', message: 'dangerouslyDisable is set and nothing is disabled; remove it.' });
      cfg.disable = null;
    } else {
      // Which setting it is, by whom and until when, on the entry the report prints.
      let entry = cfg.loosened.find((l) => l.option === 'mode' || l.option === 'skip' || /^routes\[.{0,2000}\]\.(?:skip|mode)$/.test(l.option));
      if (entry === undefined) { entry = { option: 'mode', from: 'block', to: disabled }; cfg.loosened.push(entry); }
      entry.owner = cfg.disable.owner;
      entry.reason = cfg.disable.reason;
      entry.until = new Date(cfg.disable.until).toISOString();
      entry.approvedBy = 'dangerouslyDisable';
    }
  }
  cfg.loosened = cfg.loosened.filter((l) => l.option !== 'dangerouslyDisable');

  const unsafe = insecure(cfg, user);
  if (cfg.strict && cfg.production) {
    const open = unsafe.filter((w) => w.fatal && !cfg.exceptions.some((e) => e.expires > now && layers.covers(e.path, w.option)));
    if (open.length !== 0) {
      throw new TypeError('ironwall: insecure settings, refused in strict mode in production:\n  ' + open.map((w) => w.option + ': ' + w.message).join('\n  ') +
        '\nChange them, or record an approved exception { path, reason, owner, expires } for each.');
    }
  }
  for (const w of unsafe) warnings.push({ code: w.code, message: w.message, option: w.option });
  return cfg;
}

module.exports = { resolveConfig, resolveRoutes, fromFile, SENSITIVITY, DEFAULT_AUTH_PATHS, TOP_LEVEL, ROUTE_KEYS, CONFIG_FILE };
