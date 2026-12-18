'use strict';

/**
 * Tool-call firewall.
 *
 * A model answers with tool calls; the application executes them. Between those
 * two steps everything the model asked for has to be checked, because the model
 * is steered by whatever text it has read - a retrieved document, a web page,
 * the output of an earlier tool. This module validates a call against a small
 * schema, keeps file arguments inside their directory, keeps URL arguments off
 * the private network, refuses arguments that were copied out of untrusted
 * content, requires human approval where the spec asks for it, and bounds how
 * long an agent loop may run.
 *
 * Every check is synchronous, allocation-light and bounded; no network, no DNS.
 */

const { safePath } = require('../rasp/path');
const { checkUrl, compileAllow } = require('../rasp/outbound');
const { quoteStateAt } = require('../rasp/shell');

const TYPES = new Set(['string', 'number', 'integer', 'boolean', 'array', 'object']);
const MAX_DEPTH = 8;
const MAX_NODES = 5000;
const MAX_KEYS = 64;
const DEFAULT_ARGUMENT_BYTES = 16384;
const DEFAULT_PATTERN_MAX = 1024;
const TAINT_MAX_ENTRIES = 64;
const TAINT_MAX_BYTES = 262144;
const TAINT_MIN_MATCH = 8;
const TAINT_MAX_VALUE = 4096;
const REPEAT_MAX_KEYS = 64;

// Mirrors lib/rasp/shell.js: what a value has to avoid to stay plain text in each quoting context.
const META_UNQUOTED = /[;&|`$<>(){}\n\r'"\\]/;
const META_DOUBLE = /["$`\\]/;
const BASE64_RUN = /[A-Za-z0-9+/]{16,2048}={0,2}/g;

function blocked(id, detail, call) {
  return { allowed: false, id, detail, call };
}

function ok(call) {
  return { allowed: true, id: null, detail: '', call };
}

function blockedError(id, detail, name) {
  const err = new Error('ironwall: tool call blocked (' + id + ')');
  err.code = 'IRONWALL_TOOL_BLOCKED';
  err.id = id;
  err.detail = detail;
  err.tool = name;
  return err;
}

// ---------------------------------------------------------------------------------------------
// Spec compilation
// ---------------------------------------------------------------------------------------------

function compileArg(name, raw) {
  const spec = raw === null || raw === undefined ? {} : raw;
  const type = typeof spec.type === 'string' ? spec.type.toLowerCase() : null;
  if (type !== null && !TYPES.has(type)) throw new TypeError('ironwall: unknown type "' + spec.type + '" for argument ' + name);
  const out = {
    name,
    type,
    required: spec.required === true,
    enum: Array.isArray(spec.enum) && spec.enum.length ? new Set(spec.enum) : null,
    maxLength: typeof spec.maxLength === 'number' ? spec.maxLength : null,
    minimum: typeof spec.minimum === 'number' ? spec.minimum : null,
    maximum: typeof spec.maximum === 'number' ? spec.maximum : null,
    maxItems: typeof spec.maxItems === 'number' ? spec.maxItems : null,
    pattern: spec.pattern instanceof RegExp ? spec.pattern : (typeof spec.pattern === 'string' ? new RegExp(spec.pattern) : null),
    patternMaxLength: typeof spec.patternMaxLength === 'number' ? spec.patternMaxLength : DEFAULT_PATTERN_MAX,
    properties: null,
    items: spec.items !== null && typeof spec.items === 'object' ? compileArg(name + '[]', spec.items) : null,
    paths: spec.paths !== null && typeof spec.paths === 'object' ? spec.paths : (typeof spec.base === 'string' ? { base: spec.base } : null),
    urls: spec.urls !== null && typeof spec.urls === 'object' ? compileUrls(spec.urls) : null,
    trusted: spec.trusted === true
  };
  if (spec.properties !== null && typeof spec.properties === 'object') {
    out.properties = new Map();
    for (const key of Object.keys(spec.properties)) out.properties.set(key, compileArg(name + '.' + key, spec.properties[key]));
  }
  return out;
}

function compileUrls(raw) {
  const list = Array.isArray(raw.allowHosts) ? raw.allowHosts : (raw.allowHosts ? [raw.allowHosts] : []);
  return {
    allow: list.length ? compileAllow(list) : null,
    allowPrivate: raw.allowPrivate === true,
    schemes: Array.isArray(raw.schemes) && raw.schemes.length ? raw.schemes.map((s) => (s.endsWith(':') ? s : s + ':').toLowerCase()) : null
  };
}

function compileTool(name, raw) {
  const spec = raw === null || raw === undefined || raw === true ? {} : raw;
  const tool = {
    name,
    args: null,
    strict: false,
    confirm: spec.confirm === true,
    shell: spec.shell === true ? {} : (spec.shell !== null && typeof spec.shell === 'object' ? spec.shell : null),
    paths: null,
    pathArgs: null,
    urls: null,
    urlArgs: null,
    maxArguments: typeof spec.maxArguments === 'number' ? spec.maxArguments : MAX_KEYS,
    maxArgumentBytes: typeof spec.maxArgumentBytes === 'number' ? spec.maxArgumentBytes : null
  };
  const args = spec.args || spec.arguments || spec.parameters;
  if (args !== null && typeof args === 'object') {
    tool.args = new Map();
    tool.strict = true;
    for (const key of Object.keys(args)) tool.args.set(key, compileArg(key, args[key]));
    if (Array.isArray(spec.required)) for (const key of spec.required) { const a = tool.args.get(key); if (a !== undefined) a.required = true; }
  }
  if (spec.unknownArguments === 'allow') tool.strict = false;
  if (spec.paths !== null && typeof spec.paths === 'object') {
    tool.paths = spec.paths;
    tool.pathArgs = Array.isArray(spec.paths.args) ? new Set(spec.paths.args) : null;
  }
  if (spec.urls !== null && typeof spec.urls === 'object') {
    tool.urls = compileUrls(spec.urls);
    tool.urlArgs = Array.isArray(spec.urls.args) ? new Set(spec.urls.args) : null;
  }
  if (tool.shell !== null && tool.shell.quote !== undefined && !['none', 'single', 'double'].includes(tool.shell.quote)) {
    throw new TypeError('ironwall: shell.quote must be "none", "single" or "double"');
  }
  return tool;
}

// ---------------------------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------------------------

/** Byte size of an argument object, giving up as soon as it is over `limit`. */
function argumentBytes(value, limit) {
  let total = 0;
  let nodes = 0;
  const stack = [[value, 0]];
  while (stack.length !== 0) {
    const [v, depth] = stack.pop();
    if (++nodes > MAX_NODES) return limit + 1;
    if (depth > MAX_DEPTH) continue; // too deep to execute; checkParsed() refuses it on depth
    if (typeof v === 'string') total += Buffer.byteLength(v);
    else if (typeof v === 'number' || typeof v === 'boolean' || v === null || v === undefined) total += 8;
    else if (Array.isArray(v)) { total += 2 + v.length; for (let i = 0; i < v.length; i++) stack.push([v[i], depth + 1]); }
    else if (typeof v === 'object') {
      const keys = Object.keys(v);
      total += 2 + keys.length * 3;
      for (let i = 0; i < keys.length; i++) { total += keys[i].length; stack.push([v[keys[i]], depth + 1]); }
    }
    if (total > limit) return limit + 1;
  }
  return total;
}

function valueDepth(value, depth) {
  if (depth > MAX_DEPTH || value === null || typeof value !== 'object') return depth;
  let deepest = depth;
  const keys = Array.isArray(value) ? null : Object.keys(value);
  const n = keys === null ? value.length : keys.length;
  for (let i = 0; i < n && i < 256; i++) {
    const d = valueDepth(keys === null ? value[i] : value[keys[i]], depth + 1);
    if (d > deepest) deepest = d;
    if (deepest > MAX_DEPTH) return deepest;
  }
  return deepest;
}

function typeOf(v) {
  if (Array.isArray(v)) return 'array';
  if (v === null) return 'null';
  return typeof v;
}

function typeMatches(want, v) {
  if (want === 'integer') return typeof v === 'number' && Number.isInteger(v);
  if (want === 'number') return typeof v === 'number' && Number.isFinite(v);
  if (want === 'array') return Array.isArray(v);
  if (want === 'object') return v !== null && typeof v === 'object' && !Array.isArray(v);
  return typeof v === want;
}

// ---------------------------------------------------------------------------------------------
// Untrusted content
// ---------------------------------------------------------------------------------------------

/** Lower-cased, with whitespace and the separators a model freely re-formats removed. */
function normalize(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c <= 32 || c === 0x2d || c === 0x5f || c === 0xa0 || c === 0x200b) continue;
    out += c >= 65 && c <= 90 ? String.fromCharCode(c + 32) : s[i];
  }
  return out;
}

function decodeVariants(text) {
  const out = [];
  if (text.indexOf('%') !== -1 && text.length <= TAINT_MAX_BYTES) {
    try { const d = decodeURIComponent(text); if (d !== text) out.push(d); } catch (_) { /* not percent-encoded */ }
  }
  if (text.length >= 16) {
    BASE64_RUN.lastIndex = 0;
    let m;
    let n = 0;
    while ((m = BASE64_RUN.exec(text)) !== null && ++n <= 16) {
      const run = m[0];
      if (run.length % 4 !== 0 && run.length < 20) continue;
      try {
        const d = Buffer.from(run, 'base64').toString('utf8');
        if (d.length >= TAINT_MIN_MATCH && !d.includes('\ufffd')) out.push(d);
      } catch (_) { /* not base64 */ }
    }
  }
  return out;
}

/** Bounded store of the untrusted text seen this turn, normalised for substring matching. */
class Taint {
  constructor() {
    this.entries = [];
    this.bytes = 0;
  }

  add(text) {
    if (typeof text !== 'string' || text.length < TAINT_MIN_MATCH) return;
    const forms = [text];
    const extra = decodeVariants(text);
    for (let i = 0; i < extra.length; i++) forms.push(extra[i]);
    let body = '';
    for (let i = 0; i < forms.length; i++) body += (body === '' ? '' : '\n') + normalize(forms[i]);
    if (body.length < TAINT_MIN_MATCH) return;
    if (body.length > TAINT_MAX_BYTES) body = body.slice(0, TAINT_MAX_BYTES);
    this.entries.push(body);
    this.bytes += body.length;
    while (this.entries.length > TAINT_MAX_ENTRIES || this.bytes > TAINT_MAX_BYTES) {
      if (this.entries.length <= 1) break;
      this.bytes -= this.entries.shift().length;
    }
  }

  clear() { this.entries.length = 0; this.bytes = 0; }

  /** @returns {boolean} true when `value` appears inside untrusted content */
  holds(value) {
    if (this.entries.length === 0 || typeof value !== 'string') return false;
    const v = normalize(value.length > TAINT_MAX_VALUE ? value.slice(0, TAINT_MAX_VALUE) : value);
    if (v.length < TAINT_MIN_MATCH) return false;
    for (let i = 0; i < this.entries.length; i++) if (this.entries[i].indexOf(v) !== -1) return true;
    return false;
  }
}

// ---------------------------------------------------------------------------------------------
// Session bookkeeping
// ---------------------------------------------------------------------------------------------

function stableStringify(value, depth) {
  if (depth > MAX_DEPTH) return '"..."';
  if (value === null || value === undefined) return 'null';
  const t = typeof value;
  if (t === 'number' || t === 'boolean') return String(value);
  if (t === 'string') return JSON.stringify(value.length > 1024 ? value.slice(0, 1024) : value);
  if (Array.isArray(value)) {
    let s = '[';
    for (let i = 0; i < value.length && i < 256; i++) s += (i === 0 ? '' : ',') + stableStringify(value[i], depth + 1);
    return s + ']';
  }
  if (t !== 'object') return 'null';
  const keys = Object.keys(value).sort();
  let s = '{';
  for (let i = 0; i < keys.length && i < MAX_KEYS; i++) s += (i === 0 ? '' : ',') + JSON.stringify(keys[i]) + ':' + stableStringify(value[keys[i]], depth + 1);
  return s + '}';
}

/** 32-bit FNV-1a, so a repeat table costs one number per distinct call. */
function hash32(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
  }
  return h;
}

function callHash(call) {
  return call.name + ':' + hash32(stableStringify(call.arguments, 0)).toString(36);
}

// ---------------------------------------------------------------------------------------------
// The firewall
// ---------------------------------------------------------------------------------------------

/**
 * Build a firewall for the tools a model may call.
 * @param {object} [spec] { tools, unknown: 'block'|'allow', maxArgumentBytes, untrusted: string[] }
 * @returns {{check: Function, checkMany: Function, wrap: Function, run: Function, session: Function, taint: Function, clearTaint: Function, tools: string[]}}
 */
function toolFirewall(spec) {
  const conf = spec || {};
  const tools = new Map();
  const declared = conf.tools || {};
  for (const name of Object.keys(declared)) tools.set(name, compileTool(name, declared[name]));
  const unknownPolicy = conf.unknown === 'allow' ? 'allow' : 'block';
  const maxArgumentBytes = typeof conf.maxArgumentBytes === 'number' ? conf.maxArgumentBytes : DEFAULT_ARGUMENT_BYTES;
  const taint = new Taint();
  if (Array.isArray(conf.untrusted)) for (const t of conf.untrusted) taint.add(t);
  else if (typeof conf.untrusted === 'string') taint.add(conf.untrusted);

  function parseCall(raw) {
    const src = raw !== null && typeof raw === 'object' && raw.function !== null && typeof raw.function === 'object' ? raw.function : raw;
    if (src === null || typeof src !== 'object') return { error: 'tool.bad-arguments', detail: 'call is not an object', call: { name: '', arguments: {} } };
    const name = typeof src.name === 'string' ? src.name : '';
    let args = src.arguments !== undefined ? src.arguments : (src.args !== undefined ? src.args : (src.input !== undefined ? src.input : src.parameters));
    if (args === undefined || args === null) args = {};
    if (typeof args === 'string') {
      const text = args.trim();
      if (Buffer.byteLength(text) > maxArgumentBytes) return { error: 'tool.arguments-too-large', detail: 'arguments exceed ' + maxArgumentBytes + ' bytes', call: { name, arguments: {} } };
      if (text === '') args = {};
      else {
        try { args = JSON.parse(text); } catch (_) { return { error: 'tool.bad-arguments', detail: 'arguments are not valid JSON', call: { name, arguments: {} } }; }
      }
    }
    if (args === null || typeof args !== 'object' || Array.isArray(args)) {
      return { error: 'tool.bad-arguments', detail: 'arguments must be an object', call: { name, arguments: {} } };
    }
    return { error: null, detail: '', call: { name, arguments: args } };
  }

  function checkValue(arg, value, call, path) {
    if (arg.type !== null && !typeMatches(arg.type, value)) return blocked('tool.bad-type', path + ': expected ' + arg.type + ', got ' + typeOf(value), call);
    if (arg.enum !== null && !arg.enum.has(value)) return blocked('tool.out-of-range', path + ': value is not one of the allowed values', call);
    if (typeof value === 'string') {
      if (arg.maxLength !== null && value.length > arg.maxLength) return blocked('tool.too-long', path + ': ' + value.length + ' characters, limit ' + arg.maxLength, call);
      if (arg.pattern !== null) {
        if (value.length > arg.patternMaxLength) return blocked('tool.too-long', path + ': too long to match against its pattern', call);
        arg.pattern.lastIndex = 0;
        if (!arg.pattern.test(value)) return blocked('tool.pattern', path + ': does not match ' + arg.pattern, call);
      }
    }
    if (typeof value === 'number') {
      if (arg.minimum !== null && value < arg.minimum) return blocked('tool.out-of-range', path + ': below ' + arg.minimum, call);
      if (arg.maximum !== null && value > arg.maximum) return blocked('tool.out-of-range', path + ': above ' + arg.maximum, call);
    }
    if (Array.isArray(value)) {
      if (arg.maxItems !== null && value.length > arg.maxItems) return blocked('tool.too-long', path + ': ' + value.length + ' items, limit ' + arg.maxItems, call);
      if (arg.items !== null) {
        for (let i = 0; i < value.length && i < 1024; i++) {
          const v = checkValue(arg.items, value[i], call, path + '[' + i + ']');
          if (v !== null) return v;
        }
      }
    }
    if (arg.properties !== null && value !== null && typeof value === 'object' && !Array.isArray(value)) {
      const keys = Object.keys(value);
      if (keys.length > MAX_KEYS) return blocked('tool.too-many-arguments', path + ': ' + keys.length + ' properties, limit ' + MAX_KEYS, call);
      for (let i = 0; i < keys.length; i++) {
        const sub = arg.properties.get(keys[i]);
        if (sub === undefined) return blocked('tool.unknown-argument', path + '.' + keys[i] + ' is not declared', call);
        const v = checkValue(sub, value[keys[i]], call, path + '.' + keys[i]);
        if (v !== null) return v;
      }
      for (const [key, sub] of arg.properties) {
        if (sub.required && (value[key] === undefined || value[key] === null)) return blocked('tool.missing-argument', path + '.' + key + ' is required', call);
      }
    }
    return null;
  }

  function checkPath(base, opts, value, call, path) {
    if (typeof value !== 'string') return null;
    try {
      safePath(base, value, opts);
    } catch (err) {
      return blocked('tool.path-escape', path + ': ' + (err.reason || 'invalid path'), call);
    }
    return null;
  }

  function checkUrlArg(urls, value, call, path) {
    if (typeof value !== 'string') return null;
    const res = checkUrl(value, { allow: urls.allow || undefined, allowPrivate: urls.allowPrivate, schemes: urls.schemes || undefined });
    if (!res.ok) return blocked('tool.ssrf', path + ': ' + res.reason, call);
    if (urls.allow !== null && !urls.allow.host(res.host)) return blocked('tool.ssrf', path + ': host ' + res.host + ' is not allowed', call);
    return null;
  }

  function checkShell(tool, value, call, path) {
    if (typeof value !== 'string' || value.length === 0) return null;
    const quote = tool.shell.quote || 'none';
    const sample = value.length > 8192 ? value.slice(0, 8192) : value;
    let bad;
    if (quote === 'single') bad = sample.indexOf("'") !== -1;
    else if (quote === 'double') bad = META_DOUBLE.test(sample);
    else bad = META_UNQUOTED.test(sample);
    if (!bad && quote !== 'none' && quoteStateAt(sample, sample.length) !== 0) bad = true;
    if (bad) return blocked('tool.shell', path + ': shell metacharacters are not allowed here', call);
    return null;
  }

  function scanValues(tool, call, extraTaint) {
    const args = call.arguments;
    const keys = Object.keys(args);
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      const value = args[key];
      const arg = tool !== null && tool.args !== null ? tool.args.get(key) : undefined;
      if (arg !== undefined && arg.paths !== null) {
        const v = checkPath(arg.paths.base, arg.paths, value, call, key);
        if (v !== null) return v;
      } else if (tool !== null && tool.paths !== null && (tool.pathArgs === null || tool.pathArgs.has(key)) && typeof value === 'string') {
        const v = checkPath(tool.paths.base, tool.paths, value, call, key);
        if (v !== null) return v;
      }
      if (arg !== undefined && arg.urls !== null) {
        const v = checkUrlArg(arg.urls, value, call, key);
        if (v !== null) return v;
      } else if (tool !== null && tool.urls !== null && (tool.urlArgs === null || tool.urlArgs.has(key)) && typeof value === 'string') {
        const v = checkUrlArg(tool.urls, value, call, key);
        if (v !== null) return v;
      }
      if (tool !== null && tool.shell !== null) {
        const v = checkShell(tool, value, call, key);
        if (v !== null) return v;
      }
      if (typeof value === 'string' && (arg === undefined || (arg.enum === null && !arg.trusted))) {
        if (taint.holds(value) || (extraTaint !== null && extraTaint.holds(value))) {
          return blocked('tool.injected-argument', key + ': the value comes from untrusted content', call);
        }
      }
      if (Array.isArray(value) && value.length <= 256) {
        for (let j = 0; j < value.length; j++) {
          const item = value[j];
          if (typeof item !== 'string') continue;
          if (tool !== null && tool.shell !== null) {
            const v = checkShell(tool, item, call, key + '[' + j + ']');
            if (v !== null) return v;
          }
          if (taint.holds(item) || (extraTaint !== null && extraTaint.holds(item))) {
            return blocked('tool.injected-argument', key + '[' + j + ']: the value comes from untrusted content', call);
          }
        }
      }
    }
    return null;
  }

  /**
   * Judge one tool call.
   * @param {object} raw { name, arguments } - OpenAI's { function: { name, arguments } } is accepted too
   * @param {object} [opts] { approved: true } for tools declared `confirm: true`, { untrusted: string[] } for this call only
   * @returns {{allowed: boolean, id: string|null, detail: string, call: {name: string, arguments: object}}}
   */
  function check(raw, opts) {
    return checkParsed(parseCall(raw), opts);
  }

  function checkParsed(parsed, opts) {
    if (parsed.error !== null) return blocked(parsed.error, parsed.detail, parsed.call);
    const call = parsed.call;
    if (call.name === '') return blocked('tool.unknown', 'the call has no tool name', call);
    const tool = tools.get(call.name) || null;
    if (tool === null && unknownPolicy === 'block') return blocked('tool.unknown', call.name + ' is not a declared tool', call);

    const limit = tool !== null && tool.maxArgumentBytes !== null ? tool.maxArgumentBytes : maxArgumentBytes;
    if (argumentBytes(call.arguments, limit) > limit) return blocked('tool.arguments-too-large', 'arguments exceed ' + limit + ' bytes', call);

    const keys = Object.keys(call.arguments);
    const maxArgs = tool !== null ? tool.maxArguments : MAX_KEYS;
    if (keys.length > maxArgs) return blocked('tool.too-many-arguments', keys.length + ' arguments, limit ' + maxArgs, call);
    if (valueDepth(call.arguments, 0) > MAX_DEPTH) return blocked('tool.bad-type', 'arguments are nested deeper than ' + MAX_DEPTH, call);

    if (tool !== null && tool.args !== null) {
      for (let i = 0; i < keys.length; i++) {
        const key = keys[i];
        const arg = tool.args.get(key);
        if (arg === undefined) {
          if (tool.strict) return blocked('tool.unknown-argument', key + ' is not an argument of ' + call.name, call);
          continue;
        }
        const value = call.arguments[key];
        if (value === undefined || value === null) {
          if (arg.required) return blocked('tool.missing-argument', key + ' is required', call);
          continue;
        }
        const v = checkValue(arg, value, call, key);
        if (v !== null) return v;
      }
      for (const [key, arg] of tool.args) {
        if (arg.required && (call.arguments[key] === undefined || call.arguments[key] === null)) return blocked('tool.missing-argument', key + ' is required', call);
      }
    }

    let extraTaint = null;
    if (opts && opts.untrusted) {
      extraTaint = new Taint();
      const list = Array.isArray(opts.untrusted) ? opts.untrusted : [opts.untrusted];
      for (let i = 0; i < list.length && i < TAINT_MAX_ENTRIES; i++) extraTaint.add(list[i]);
    }
    const v = scanValues(tool, call, extraTaint);
    if (v !== null) return v;

    if (tool !== null && tool.confirm && !(opts && opts.approved === true)) {
      return blocked('tool.needs-confirmation', call.name + ' needs explicit human approval', call);
    }
    return ok(call);
  }

  /**
   * Judge a batch of calls.
   * @returns {object} the first refusal, or { allowed: true }
   */
  function checkMany(calls, opts) {
    if (!Array.isArray(calls)) return check(calls, opts);
    for (let i = 0; i < calls.length; i++) {
      const v = check(calls[i], opts);
      if (!v.allowed) return v;
    }
    return { allowed: true, id: null, detail: '', call: null };
  }

  /**
   * Wrap a handler so that it refuses arguments the firewall rejects.
   * @param {string} name the declared tool name
   * @param {Function} fn the handler
   * @param {object|Function} [opts] check options, or a function of the arguments returning them
   * @returns {Function} (args, ...rest) => fn(checkedArgs, ...rest)
   */
  function wrap(name, fn, opts) {
    if (typeof fn !== 'function') throw new TypeError('ironwall: wrap() needs a function');
    const wrapped = function (args, ...rest) {
      const v = check({ name, arguments: args }, typeof opts === 'function' ? opts(args) : opts);
      if (!v.allowed) throw blockedError(v.id, v.detail, name);
      return fn.call(this, v.call.arguments, ...rest);
    };
    Object.defineProperty(wrapped, 'name', { value: name });
    return wrapped;
  }

  /**
   * Check a call and run its handler.
   * @param {object} call { name, arguments }
   * @param {object} handlers name -> handler
   * @param {object} [opts] check options, { approved: true } among them
   * @throws {Error} with code IRONWALL_TOOL_BLOCKED when the call is refused
   */
  function run(call, handlers, opts) {
    const v = check(call, opts);
    if (!v.allowed) throw blockedError(v.id, v.detail, v.call.name);
    const fn = handlers !== null && typeof handlers === 'object' ? handlers[v.call.name] : undefined;
    if (typeof fn !== 'function') throw blockedError('tool.unknown', 'no handler for ' + v.call.name, v.call.name);
    return fn(v.call.arguments, v.call);
  }

  /**
   * Budget for one agent loop: how many steps, how many identical steps and how long.
   * @param {object} [opts] { maxSteps: 12, maxRepeats: 3, maxMs: 60000, now: () => Date.now() }
   */
  function session(opts) {
    const o = opts || {};
    const maxSteps = typeof o.maxSteps === 'number' ? o.maxSteps : 12;
    const maxRepeats = typeof o.maxRepeats === 'number' ? o.maxRepeats : 3;
    const maxMs = typeof o.maxMs === 'number' ? o.maxMs : 60000;
    const now = typeof o.now === 'function' ? o.now : Date.now;
    const started = now();
    const seen = new Map();
    let steps = 0;
    let closed = false;

    return {
      step(call, stepOpts) {
        const parsed = parseCall(call);
        const shown = parsed.call;
        if (closed) return blocked('tool.loop-limit', 'the session is closed', shown);
        const elapsed = now() - started;
        if (elapsed >= maxMs) return blocked('tool.time-limit', 'the agent loop ran for ' + elapsed + 'ms, limit ' + maxMs, shown);
        if (steps >= maxSteps) return blocked('tool.loop-limit', 'the agent loop took ' + steps + ' steps, limit ' + maxSteps, shown);
        steps++;
        const v = checkParsed(parsed, stepOpts);
        if (parsed.error !== null) return v;
        const key = callHash(v.call);
        const count = (seen.get(key) || 0) + 1;
        if (seen.size >= REPEAT_MAX_KEYS && !seen.has(key)) seen.delete(seen.keys().next().value);
        seen.set(key, count);
        if (!v.allowed) return v;
        if (count > maxRepeats) return blocked('tool.repeat-limit', v.call.name + ' was called with the same arguments ' + count + ' times, limit ' + maxRepeats, v.call);
        return v;
      },
      get steps() { return steps; },
      get elapsedMs() { return now() - started; },
      /** End the session; later steps are refused. @returns {{steps: number, elapsedMs: number, distinct: number}} */
      done() {
        closed = true;
        const summary = { steps, elapsedMs: now() - started, distinct: seen.size };
        seen.clear();
        return summary;
      }
    };
  }

  return {
    check,
    checkMany,
    wrap,
    run,
    session,
    /** Add untrusted content (a retrieved document, a page, earlier tool output) for this turn. */
    taint(text) { taint.add(text); return this; },
    clearTaint() { taint.clear(); return this; },
    get tools() { return Array.from(tools.keys()); }
  };
}

module.exports = { toolFirewall };
