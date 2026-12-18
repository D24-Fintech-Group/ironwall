'use strict';

/**
 * What a field's name says about how its value is treated.
 *
 * Most values go through the rule engine as they are. Four kinds do not:
 *
 *   password   any character is valid in a password, so the value is never scanned and never
 *              reaches a log; it gets a type and a length check and nothing else
 *   prose      a field the team marked (or the learning store learned) as free text: a
 *              signature match there is recorded and scored, not refused
 *   relaxed    one named field for which named rules are left out
 *   convention operator syntax a framework uses by design (Strapi filters), limited to the
 *              operators the framework documents
 *
 * In every case the value still reaches ctx.inputs, so the guards at the database and at
 * the shell see it change a query. Nothing here applies to headers, cookies, credentials
 * or identifiers: an attempt to mark one is refused at startup.
 *
 * lib/body.js calls enter/pair/keyAllowed/password/scan for every field of a body or query
 * string. Each returns a shared frozen tag or a finding; none of them allocates for a field
 * it has nothing to say about, and none of them throws.
 */

const { LOC } = require('../loc');
const { decodeForm, trimEnd } = require('../util');
const R = require('../core/request');

// Names as they are written, without regard to case, "_" and "-": new_password, newPassword, NEW-PASSWORD.
const PASSWORD_NAMES = [
  'password', 'passwd', 'pwd', 'pass', 'passphrase',
  'currentpassword', 'newpassword', 'oldpassword', 'passwordconfirmation', 'confirmpassword', 'passwordconfirm',
  'confirmnewpassword', 'newpasswordconfirmation', 'repeatpassword', 'passwordrepeat', 'passwordagain',
  'retypepassword', 'verifypassword', 'password1', 'password2', 'newpassword1', 'newpassword2',
  'userpassword', 'loginpassword', 'plainpassword'
];
// Every built-in name contains one of these; a key without them is not looked at twice.
const PASSWORD_GATE = /pass|pwd/i;
const PASSWORD_MAX = 1024;

// Names that carry a credential or an identifier. Their values are never exempt from anything.
const NEVER_NAMES = new Set([
  'authorization', 'auth', 'proxyauthorization', 'cookie', 'setcookie', 'token', 'key', 'apikey', 'xapikey', 'secret',
  'clientsecret', 'session', 'sessionid', 'sid', 'jwt', 'bearer', 'hmac', 'nonce', 'otp', 'csrf', 'xsrf',
  'id', 'uuid', 'guid', 'oid', 'pk', 'credential', 'credentials'
]);
// user_id, user-id, userId, userID; access_token, csrfToken; api_key, apiKey; client_secret.
const NEVER_SUFFIX = /(?:[_-]id|[a-z0-9]I[dD]|[_-]key|[a-z0-9]Key)$/;
const NEVER_SUFFIX_LOWER = /(?:token|secret|uuid|apikey)$/;
// Notes from one request: the risk score is shared with every other module.
const MAX_PROSE_NOTES = 2;
const BODY_PREFIXES = new Set(['body', 'query']);
const REFUSED_PREFIXES = new Set(['header', 'headers', 'cookie', 'cookies', 'path', 'params', 'param', 'url']);
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

// The operators of the Strapi REST filter syntax, as documented. Nothing else is part of the convention.
const STRAPI_OPERATORS = new Set([
  '$eq', '$eqi', '$ne', '$nei', '$lt', '$lte', '$gt', '$gte', '$in', '$notIn', '$contains', '$notContains', '$containsi',
  '$notContainsi', '$null', '$notNull', '$between', '$startsWith', '$startsWithi', '$endsWith', '$endsWithi', '$or', '$and', '$not'
]);
const STRAPI_ROOTS = new Set(['filters', 'populate', 'sort', 'fields', 'pagination']);
// The rules that exist to refuse operator syntax in a name. Left out for a name that passed the convention check, and only for it.
const OPERATOR_NAME_RULES = new Set(['nosql.operator-key', 'nosql.bracket-operator', 'nosql.operator-value']);
const CONVENTIONS = ['strapi'];

function makeTag(kind, prose, skip, nameSkip, strapi) {
  return Object.freeze({ kind, prose, skip, nameSkip, strapi });
}
const ROOT = makeTag('plain', false, null, null, false);
const PASSWORD = makeTag('password', false, null, null, false);
const PROSE = makeTag('prose', true, null, null, false);
// A JSON subtree under a top-level "filters" key.
const STRAPI_TREE = makeTag('convention', false, null, null, true);
// A query-string name such as filters[title][$containsi].
const STRAPI_NAME = makeTag('convention', false, null, OPERATOR_NAME_RULES, false);

function finding(detail, strikes) {
  return { id: 'input.password-shape', status: 400, strikes, detail };
}

/** new_password, newPassword and NEW-PASSWORD are one name. */
function normName(name) {
  return name.toLowerCase().replace(/[_-]/g, '');
}

/** "user[password]" and "user.password" name the field "password"; "tags[]" and "tags[0]" name "tags". */
function leafName(name) {
  let end = name.length;
  for (let guard = 0; guard < 8; guard++) {
    if (end > 0 && name.charCodeAt(end - 1) === 93) { // ']'
      const open = name.lastIndexOf('[', end - 1);
      if (open === -1) return name.slice(0, end);
      const seg = name.slice(open + 1, end - 1);
      if (seg.length !== 0 && !/^\d{1,9}$/.test(seg)) return seg;
      end = open;
      continue;
    }
    break;
  }
  const s = end === name.length ? name : name.slice(0, end);
  const dot = s.lastIndexOf('.');
  return dot === -1 || dot === s.length - 1 ? s : s.slice(dot + 1);
}

/** Does this name carry a credential or an identifier? */
function neverExempt(name) {
  if (NEVER_NAMES.has(normName(name))) return true;
  return NEVER_SUFFIX.test(name) || NEVER_SUFFIX_LOWER.test(name.toLowerCase());
}

/**
 * Parse one line of `real.prose` or one key of `real.relax`:
 *   "comment"   "body.comment"   "query.q"   "POST /support/tickets body.message"   "/support/* message"
 * @returns {{method: string, path: string, loc: number, name: string}}
 */
function parseFieldSpec(text, where) {
  if (typeof text !== 'string' || text.length === 0 || text.length > 300) throw new TypeError('ironwall: ' + where + ' must be a field name such as "comment" or "POST /support/tickets body.message"');
  const parts = text.trim().split(/\s+/);
  if (parts.length > 3) throw new TypeError('ironwall: ' + where + ' "' + text + '" has too many parts: write "[METHOD] [/path] field"');
  let field = parts.pop();
  let method = '';
  let path = '';
  if (parts.length === 2) {
    method = parts[0].toUpperCase();
    path = parts[1];
    if (!METHODS.has(method)) throw new TypeError('ironwall: ' + where + ' "' + text + '": unknown method ' + parts[0]);
  } else if (parts.length === 1) path = parts[0];
  if (path !== '' && path.charCodeAt(0) !== 47) throw new TypeError('ironwall: ' + where + ' "' + text + '": the route must start with "/"');
  let loc = LOC.BODY | LOC.QUERY;
  const dot = field.indexOf('.');
  if (dot > 0) {
    const prefix = field.slice(0, dot).toLowerCase();
    if (REFUSED_PREFIXES.has(prefix)) throw new TypeError('ironwall: ' + where + ' "' + text + '": headers, cookies and the path can never be exempted; only body and query fields can');
    if (BODY_PREFIXES.has(prefix)) {
      loc = prefix === 'body' ? LOC.BODY : LOC.QUERY;
      field = field.slice(dot + 1);
    }
  }
  if (field.length === 0 || field.length > 128 || /[\s\[\]]/.test(field)) throw new TypeError('ironwall: ' + where + ' "' + text + '": a field name is the name of one body or query field, without brackets');
  const leaf = leafName(field);
  if (neverExempt(leaf) || neverExempt(field)) throw new TypeError('ironwall: ' + where + ' "' + text + '": credentials, tokens and identifiers can never be exempted');
  return { method, path: trimEnd(path.toLowerCase(), '/') || (path === '' ? '' : '/'), loc, name: leaf };
}

/** "/support/:id/notes" and "/files/*" against a lower-cased request path. */
function matchPath(segments, pathLower) {
  const parts = pathLower.split('/');
  let n = parts.length;
  if (n > 1 && parts[n - 1] === '') n--; // trailing slash
  for (let i = 1; i < segments.length; i++) {
    const s = segments[i];
    if (s === '*' && i === segments.length - 1) return true;
    if (i >= n) return false;
    if (s !== parts[i] && s !== '*' && s.charCodeAt(0) !== 58) return false;
  }
  return n === segments.length;
}

class FieldPolicy {
  /**
   * @param {object} guard
   * @param {{passwordFields: string[], passwordLength: {min: number, max: number}, prose: string[], relax: object, strapi: boolean}} settings
   */
  constructor(guard, settings) {
    this.guard = guard;
    this.ROOT = ROOT;
    this.PASSWORD = PASSWORD;
    this.strapi = settings.strapi === true;
    this.passwordMin = settings.passwordLength.min;
    this.passwordMax = settings.passwordLength.max;
    this.counters = { passwords: 0, passwordShape: 0, proseMatches: 0, relaxed: 0, conventionKeys: 0 };

    // ---- passwords ----
    this.passwordNorm = new Set(PASSWORD_NAMES);
    let gated = true;
    const custom = [];
    for (const name of settings.passwordFields) {
      const norm = normName(name);
      this.passwordNorm.add(norm);
      custom.push(norm);
      if (!PASSWORD_GATE.test(name)) gated = false;
    }
    // With only the built-in names, a key that contains neither "pass" nor "pwd" is not a password field.
    this.passwordGate = gated ? PASSWORD_GATE : null;
    const words = ['pass(?:word|wd|phrase)?', 'pwd'].concat(custom.map((c) => c.replace(/[^a-z0-9]/g, '')).filter((c) => c.length !== 0));
    // name, optional quote, separator, optional quote, then the value up to the next delimiter
    this.secretPair = new RegExp('((?:' + words.join('|') + ')[\\w-]{0,24}["\']?\\s{0,3}[:=]\\s{0,3}["\']?)[^\\s&"\',;}]{1,128}', 'gi');
    this.secretGate = new RegExp(words.join('|'), 'i');

    // ---- prose and relaxed fields ----
    /** fields that apply on every route: name -> tag */
    this.global = { body: new Map(), query: new Map() };
    /** route-qualified fields: [{ method, segments, body: Map, query: Map }] */
    this.scoped = [];
    this._merged = new Map();
    const groups = new Map();
    const tableFor = (spec) => {
      if (spec.path === '') return this.global;
      const key = spec.method + ' ' + spec.path;
      let g = groups.get(key);
      if (g === undefined) {
        g = { method: spec.method, segments: spec.path.split('/'), body: new Map(), query: new Map() };
        groups.set(key, g);
        this.scoped.push(g);
      }
      return g;
    };
    const put = (table, spec, prose, skip) => {
      for (const side of ['body', 'query']) {
        if ((spec.loc & (side === 'body' ? LOC.BODY : LOC.QUERY)) === 0) continue;
        const had = table[side].get(spec.name);
        const allSkip = had !== undefined && had.skip !== null ? new Set([...had.skip, ...(skip || [])]) : skip;
        const isProse = prose || (had !== undefined && had.prose);
        table[side].set(spec.name, isProse && allSkip === null ? PROSE : makeTag(isProse ? 'prose' : 'relaxed', isProse, allSkip, null, false));
      }
    };
    for (const spec of settings.prose) put(tableFor(spec), spec, true, null);
    for (const item of settings.relax) put(tableFor(item.spec), item.spec, false, item.rules);
    this.configured = this.global.body.size + this.global.query.size + this.scoped.length !== 0;
    /** The learning store, when that module is on: looked up on first use, it is created after this one. */
    this.learn = undefined;
    this._unions = new WeakMap();
  }

  /** Is this key, exactly as sent, a password field? */
  isPassword(key) {
    const n = key.length;
    if (n < 3 || n > 48) return false;
    if (this.passwordGate !== null && !this.passwordGate.test(key)) return false;
    return this.passwordNorm.has(normName(key));
  }

  _learn() {
    if (this.learn !== undefined) return this.learn;
    const modules = this.guard.modules;
    if (modules === undefined || modules === null) return null; // still being built
    const inst = modules.instances.get('learn');
    this.learn = inst !== undefined && inst.api !== undefined && typeof inst.api.fieldKind === 'function' ? inst.api : null;
    return this.learn;
  }

  /** The table of marked fields that applies to this request. Worked out once per request. */
  _table(ctx) {
    if (this.scoped.length === 0 || ctx.req === null) return this.global;
    if (ctx.realTable !== undefined) return ctx.realTable;
    const method = ctx.req.method;
    let key = '';
    for (let i = 0; i < this.scoped.length; i++) {
      const g = this.scoped[i];
      if ((g.method === '' || g.method === method) && matchPath(g.segments, ctx.pathLower)) key += i + ',';
    }
    let table = this.global;
    if (key !== '') {
      table = this._merged.get(key);
      if (table === undefined) {
        table = { body: new Map(this.global.body), query: new Map(this.global.query) };
        for (const i of key.split(',')) {
          if (i === '') continue;
          const g = this.scoped[Number(i)];
          for (const [k, t] of g.body) table.body.set(k, t);
          for (const [k, t] of g.query) table.query.set(k, t);
        }
        if (this._merged.size < 256) this._merged.set(key, table);
      }
    }
    ctx.realTable = table;
    return table;
  }

  _lookup(ctx, name, loc, top) {
    if (this.configured) {
      const table = this._table(ctx);
      const tag = (loc === LOC.QUERY ? table.query : table.body).get(name);
      if (tag !== undefined) return tag;
    }
    if (top && ctx.req !== null) {
      const learn = this._learn();
      // Learned as long free text from traffic that was let through. Never for a credential or an identifier.
      if (learn !== null && learn.fieldKind(R.routeKey(ctx), loc === LOC.QUERY ? 'query' : 'body', name) === 'prose' && !neverExempt(name)) return PROSE;
    }
    return ROOT;
  }

  /**
   * A key of a JSON object. `parent` is the tag of the object it sits in, `depth` that object's depth.
   * @returns {object} PASSWORD, or the tag its value (and the elements of an array value) is scanned with
   */
  enter(ctx, parent, key, depth, loc) {
    try {
      if (this.isPassword(key)) return PASSWORD;
      if (parent.strapi) return parent;
      if (this.strapi && depth === 0 && key === 'filters') return STRAPI_TREE;
      return this._lookup(ctx, key, loc, depth === 0);
    } catch (e) {
      this.guard._internalError(e, 'real.fields');
      return ROOT;
    }
  }

  /**
   * A field name of a form body, a multipart body or the query string, decoded.
   * @returns {object} PASSWORD, or the tag its name and value are scanned with
   */
  pair(ctx, name, loc) {
    try {
      const bracket = name.charCodeAt(name.length - 1) === 93;
      const leaf = bracket || name.indexOf('.') !== -1 ? leafName(name) : name;
      if (this.isPassword(leaf)) return PASSWORD;
      if (bracket && this.strapi && loc === LOC.QUERY && name.indexOf('[$') !== -1 && strapiName(name)) return STRAPI_NAME;
      return this._lookup(ctx, leaf, loc, !bracket);
    } catch (e) {
      this.guard._internalError(e, 'real.fields');
      return ROOT;
    }
  }

  /** A key inside a Strapi filter object that is one of the documented operators: it is what it says and needs no scan. */
  keyAllowed(tag, key) {
    if (tag.strapi !== true || key.charCodeAt(0) !== 36 || !STRAPI_OPERATORS.has(key)) return false;
    this.counters.conventionKeys++;
    return true;
  }

  /**
   * The value of a password field: a type check and a length check, nothing else. The value is not
   * scanned, not stored and not part of any finding; it does reach ctx.inputs for the runtime guards.
   * @param {boolean} plus the value is form-encoded
   * @returns {object|null} finding
   */
  password(ctx, value, plus) {
    try {
      if (value === null || value === undefined) return null;
      this.counters.passwords++;
      if (typeof value !== 'string') {
        this.counters.passwordShape++;
        // An object where a password belongs is how an operator is smuggled into a sign-in query.
        if (typeof value === 'object') return finding(Array.isArray(value) ? 'an array where a password belongs' : 'an object where a password belongs', 3);
        return finding('a ' + typeof value + ' where a password belongs', 0);
      }
      let v = value;
      if (plus && value.length !== 0) {
        // One character is at most nine bytes of percent-encoding: anything longer cannot decode to a valid length.
        if (value.length > this.passwordMax * 9) { this.counters.passwordShape++; return finding('longer than ' + this.passwordMax + ' characters', 0); }
        if (value.indexOf('%') !== -1 || value.indexOf('+') !== -1) v = decodeForm(value);
      }
      const n = v.length;
      if (n > this.passwordMax) { this.counters.passwordShape++; return finding('longer than ' + this.passwordMax + ' characters', 0); }
      if (n < this.passwordMin) { this.counters.passwordShape++; return finding('shorter than ' + this.passwordMin + ' characters', 0); }
      if (ctx.inputs !== null && ctx.inputs !== undefined && n >= 2) {
        // The runtime guards compare every request value against the shell, the file path and
        // the outbound destination, and a password that reaches one of those is exactly the
        // incident worth catching - so the value goes in. What a guard finds is reported with
        // the text that matched, which for this value would be the password itself, so it is
        // named here and taken out of the detail again (lib/guard.js _redactSecrets).
        ctx.inputs.push(v);
        if (n >= 4 && ctx.secretValues !== undefined) {
          if (ctx.secretValues === null) ctx.secretValues = new Set();
          if (ctx.secretValues.size < 16) ctx.secretValues.add(v);
        }
      }
      return null;
    } catch (e) {
      this.guard._internalError(e, 'real.fields');
      return null;
    }
  }

  _union(saved, extra) {
    let per = this._unions.get(saved);
    if (per === undefined) { per = new Map(); this._unions.set(saved, per); }
    let set = per.get(extra);
    if (set === undefined) { set = new Set([...saved, ...extra]); per.set(extra, set); }
    return set;
  }

  /**
   * Run a name or a value through the rule engine the way its tag says.
   * @returns {object|null} finding
   */
  scan(g, ctx, value, loc, plus, tag, name) {
    const skip = loc === LOC.NAME ? tag.nameSkip : tag.skip;
    const prose = tag.prose === true && loc !== LOC.NAME;
    if (skip === null && !prose) return g._scan(ctx, value, loc, plus, name);
    const saved = ctx.skipRules;
    const total = ctx.total;
    const had = ctx.matches === null ? 0 : ctx.matches.length;
    if (skip !== null) {
      ctx.skipRules = saved === null ? skip : this._union(saved, skip);
      if (loc === LOC.NAME) this.counters.conventionKeys++; else this.counters.relaxed++;
    }
    let r;
    try { r = g._scan(ctx, value, loc, plus, name); } finally { ctx.skipRules = saved; }
    if (!prose || (r === null && ctx.total === total)) return r;
    // Free text that looks like an attack: recorded and scored. Whether it is one is decided where it
    // would do harm, by the guards at the database and at the shell, which have the value in ctx.inputs.
    ctx.total = total;
    let rule = r !== null && r.id !== 'rule.cumulative' ? r.id : '';
    if (rule === '' && ctx.matches !== null && ctx.matches.length > had) rule = ctx.matches[had].rule;
    this.counters.proseMatches++;
    const noted = ctx.realProseNotes === undefined ? 0 : ctx.realProseNotes;
    if (noted < MAX_PROSE_NOTES) {
      ctx.realProseNotes = noted + 1;
      g.policy.note(ctx, 'input.prose-match', (rule || 'signature') + ' in ' + String(name).slice(0, 60).replace(/[^\w.\[\]-]/g, '?'));
    }
    return null;
  }

  /** A request target with the values of password fields in its query string taken out. For the log. */
  redactUrl(url) {
    if (typeof url !== 'string') return '';
    const q = url.indexOf('?');
    if (q === -1 || q === url.length - 1) return url;
    try {
      const s = url.length > 2048 ? url.slice(0, 2048) : url;
      if (this.passwordGate !== null && !this.passwordGate.test(s)) return s;
      let out = s.slice(0, q + 1);
      let start = q + 1;
      const n = s.length;
      let count = 0;
      while (start <= n) {
        let end = s.indexOf('&', start);
        if (end === -1) end = n;
        if (++count > 200) { out += '[cut]'; break; }
        const eq = s.indexOf('=', start);
        if (eq !== -1 && eq < end) {
          const name = decodeForm(s.slice(start, eq));
          out += this.isPassword(leafName(name)) ? s.slice(start, eq + 1) + '[redacted]' : s.slice(start, end);
        } else out += s.slice(start, end);
        if (end < n) out += '&';
        start = end + 1;
      }
      return out;
    } catch (_) {
      return url.slice(0, q) + '?[redacted]';
    }
  }

  /** A log excerpt with anything that reads as "password = value" taken out. */
  redactValue(text) {
    if (typeof text !== 'string') return '';
    try {
      const s = text.length > 4096 ? text.slice(0, 4096) : text;
      if (!this.secretGate.test(s)) return s;
      return s.replace(this.secretPair, '$1[redacted]');
    } catch (_) {
      return '[redacted]';
    }
  }
}

/**
 * Is this query-string name Strapi syntax and nothing more: one of the documented top-level
 * parameters, operators only below a "filters" segment, and only documented operators?
 */
function strapiName(name) {
  const open = name.indexOf('[');
  if (open <= 0 || name.length > 512) return false;
  const root = name.slice(0, open);
  if (!STRAPI_ROOTS.has(root)) return false;
  // sort, fields and pagination take no operators; populate takes them inside a nested filters.
  let filtering = root === 'filters';
  if (!filtering && root !== 'populate') return false;
  let pos = open;
  const n = name.length;
  for (let segments = 0; pos < n; segments++) {
    if (segments > 32 || name.charCodeAt(pos) !== 91) return false;
    const close = name.indexOf(']', pos + 1);
    if (close === -1) return false;
    const seg = name.slice(pos + 1, close);
    if (seg.charCodeAt(0) === 36) {
      if (!filtering || !STRAPI_OPERATORS.has(seg)) return false;
    } else if (seg === 'filters') filtering = true;
    else if (seg.indexOf('$') !== -1 || seg.indexOf('[') !== -1) return false;
    pos = close + 1;
  }
  return true;
}

module.exports = {
  FieldPolicy, parseFieldSpec, neverExempt, leafName, normName, strapiName, matchPath,
  PASSWORD_NAMES, PASSWORD_MAX, STRAPI_OPERATORS, CONVENTIONS, ROOT, PASSWORD, PROSE
};
