'use strict';

/**
 * GraphQL request cost limits, computed from the request before execution.
 *
 * A single GraphQL request can ask for deeply nested data, repeat an expensive
 * field hundreds of times through aliases, page three nested lists a thousand
 * items wide, or batch many operations. This is a small lexer, a structural
 * walk and a static cost estimate; it does not validate against a schema.
 */

const T_NAME = 1; const T_PUNCT = 2; const T_SPREAD = 3; const T_OTHER = 4; const T_NUM = 5;

/** Arguments that bound the size of a list field. */
const SIZE_ARGS = new Set(['first', 'last', 'limit', 'take', 'count', 'pageSize', 'page_size', 'perPage', 'per_page']);
/** Arguments that identify a single object, so the field is not a list. */
const ID_ARGS = new Set(['id', 'uuid', 'guid', 'slug', 'key', 'code', 'email', 'username', 'handle', 'login', 'sku', 'isbn']);
/** Arguments only a list field takes, so an unbounded page is being asked for. */
const LIST_ARGS = new Set(['after', 'before', 'offset', 'skip', 'cursor', 'page', 'orderBy', 'order_by', 'sort', 'where', 'filter', 'search', 'ids', 'slugs', 'keys']);
/** Field names that are a list whatever the schema calls them. */
const LIST_NAMES = new Set(['nodes', 'edges', 'items', 'children', 'entries', 'elements', 'records', 'rows', 'results', 'list', 'feed', 'history', 'search', 'people']);

const DEFAULT_LIST_SIZE = 20;
const DEFAULT_MAX_COST = 10000;
const DEFAULT_MAX_TOKENS = 20000;
const DEFAULT_VAR_BYTES = 65536;
const DEFAULT_VAR_DEPTH = 16;
const SIZE_CEIL = 1e6;
const COST_CEIL = 1e12;
const WALK_BUDGET = 200000;
const DEPTH_CEIL = 400; // recursion guard: far beyond any configured maxDepth
const VAR_STEPS = 200000;

/** Tokenise, skipping strings, block strings and comments. Linear time. */
function lex(src, maxTokens) {
  const tokens = [];
  const n = src.length;
  let i = 0;
  while (i < n) {
    const c = src.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13 || c === 44 || c === 0xfeff) { i++; continue; }
    if (c === 35) { // comment
      while (i < n && src.charCodeAt(i) !== 10) i++;
      continue;
    }
    if (c === 34) { // string
      if (src.charCodeAt(i + 1) === 34 && src.charCodeAt(i + 2) === 34) {
        const end = src.indexOf('"""', i + 3);
        i = end === -1 ? n : end + 3;
      } else {
        i++;
        while (i < n) {
          const d = src.charCodeAt(i);
          if (d === 92) { i += 2; continue; }
          if (d === 34 || d === 10) break;
          i++;
        }
        i++;
      }
      tokens.push({ t: T_OTHER, v: '"' });
    } else if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95) {
      let j = i + 1;
      while (j < n) {
        const d = src.charCodeAt(j);
        if ((d >= 65 && d <= 90) || (d >= 97 && d <= 122) || d === 95 || (d >= 48 && d <= 57)) j++; else break;
      }
      tokens.push({ t: T_NAME, v: src.slice(i, j) });
      i = j;
    } else if (c === 46 && src.charCodeAt(i + 1) === 46 && src.charCodeAt(i + 2) === 46) {
      tokens.push({ t: T_SPREAD, v: '...' });
      i += 3;
    } else if (c === 123 || c === 125 || c === 40 || c === 41 || c === 91 || c === 93 || c === 58 || c === 64 || c === 36 || c === 33 || c === 61 || c === 124 || c === 38) {
      tokens.push({ t: T_PUNCT, v: src[i] });
      i++;
    } else {
      // numbers and anything else
      let j = i + 1;
      while (j < n) {
        const d = src.charCodeAt(j);
        if ((d >= 48 && d <= 57) || d === 46 || d === 45 || d === 43 || d === 101 || d === 69) j++; else break;
      }
      const digit = (c >= 48 && c <= 57) || ((c === 45 || c === 43) && j > i + 1);
      tokens.push(digit ? { t: T_NUM, v: src.slice(i, j) } : { t: T_OTHER, v: '0' });
      i = j;
    }
    if (tokens.length > maxTokens) return null;
  }
  return tokens;
}

/** A field with a plural name returns many rows: "users", "categories", but not "address" or "status". */
function looksPlural(name) {
  const n = name.length;
  if (n < 3 || name.charCodeAt(n - 1) !== 115) return false; // "s"
  const prev = name.charCodeAt(n - 2);
  return prev !== 115 && prev !== 117 && prev !== 105; // "ss", "us", "is" are singular words
}

/** A list size is a whole number, at least one, and never large enough to lose precision. */
function clampSize(n) {
  if (!Number.isFinite(n)) return 1;
  const v = Math.floor(n);
  if (v < 1) return 1;
  return v > SIZE_CEIL ? SIZE_CEIL : v;
}

/** Numeric value of a $variable from the request variables, or null. */
function varSize(vars, name) {
  if (vars === null || !Object.prototype.hasOwnProperty.call(vars, name)) return null;
  const v = vars[name];
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (Array.isArray(v)) return v.length;
  if (typeof v === 'string' && v.length !== 0 && v.length < 20) { const n = Number(v); return Number.isFinite(n) ? n : null; }
  return null;
}

/** Parsed variables, or the raw string when it is too long to be worth parsing. */
function normalizeVars(v, maxBytes) {
  if (v === null || v === undefined) return null;
  if (typeof v === 'string') {
    if (v.length === 0) return null;
    if (v.length > maxBytes) return v;
    try { const p = JSON.parse(v); return p !== null && typeof p === 'object' ? p : null; } catch (_) { return null; }
  }
  return typeof v === 'object' ? v : null;
}

/**
 * Size and nesting of the variables of a request.
 * @returns {string|null} verdict id, or null when within limits
 */
function checkVariables(vars, maxBytes, maxDepth) {
  if (typeof vars === 'string') return Buffer.byteLength(vars) > maxBytes ? 'graphql.variables-too-large' : null;
  if (vars === null || typeof vars !== 'object') return null;
  let bytes = 0;
  let steps = 0;
  const stack = [vars];
  const depths = [1];
  while (stack.length !== 0) {
    const val = stack.pop();
    const d = depths.pop();
    if (d > maxDepth) return 'graphql.variables-too-large';
    if (++steps > VAR_STEPS) return 'graphql.variables-too-large';
    if (typeof val === 'string') bytes += Buffer.byteLength(val) + 2;
    else if (val === null || typeof val !== 'object') bytes += 8;
    // The size is charged before the children are queued, not after: one array of 500 000 zeroes
    // inside the body limit would otherwise expand onto both work lists before the limit is read.
    else if (Array.isArray(val)) {
      bytes += 2 + val.length;
      if (bytes > maxBytes) return 'graphql.variables-too-large';
      for (let i = 0; i < val.length; i++) { stack.push(val[i]); depths.push(d + 1); }
    } else {
      const ks = Object.keys(val);
      bytes += 2 + ks.length;
      if (bytes > maxBytes) return 'graphql.variables-too-large';
      for (let i = 0; i < ks.length; i++) { bytes += ks[i].length + 3; stack.push(val[ks[i]]); depths.push(d + 1); }
    }
    if (bytes > maxBytes) return 'graphql.variables-too-large';
  }
  return null;
}

/** Persisted-query hash or document id of a GraphQL request body, or null. */
function persistedHash(op) {
  const ext = op.extensions;
  if (ext !== null && typeof ext === 'object') {
    const pq = ext.persistedQuery;
    if (pq !== null && typeof pq === 'object') {
      if (typeof pq.sha256Hash === 'string' && pq.sha256Hash.length !== 0) return pq.sha256Hash;
      if (typeof pq.id === 'string' && pq.id.length !== 0) return pq.id;
    }
  }
  if (typeof op.id === 'string' && op.id.length !== 0) return op.id;
  if (typeof op.documentId === 'string' && op.documentId.length !== 0) return op.documentId;
  if (typeof op.queryId === 'string' && op.queryId.length !== 0) return op.queryId;
  return null;
}

/** Introspection is allowed unless switched off, or unless "auto" meets a production process. */
function introspectionAllowed(mode) {
  if (mode === false) return false;
  if (mode === true) return true;
  return process.env.NODE_ENV !== 'production';
}

function okResult(depth, aliases, fields, directives, cost) {
  return { ok: true, depth, aliases, fields, directives, cost, listSize: 0 };
}

/**
 * Does a parsed request body look like a GraphQL request, whatever path it arrived on?
 * Used to find endpoints that were never declared as GraphQL.
 * @param {*} data parsed JSON body (object, array or anything else)
 * @returns {boolean}
 */
function looksGraphql(data, depth) {
  // A batched GraphQL request is an array of operations, never an array of arrays of arrays.
  // V8's JSON parser is not recursive, so a 12 000-deep array parses and would overflow the
  // stack here; the module layer then fails open and skips every check on that request.
  const d = depth === undefined ? 0 : depth;
  if (Array.isArray(data)) return d < 4 && data.length !== 0 && data.length < 1000 && looksGraphql(data[0], d + 1);
  if (data === null || typeof data !== 'object') return false;
  const q = data.query;
  if (typeof q === 'string' && q.length !== 0 && q.length < 1e6) {
    if (q.indexOf('{') === -1) return false;
    // "{ me { id } }", "query X { ... }", "mutation { ... }", "fragment F on T { ... }"
    let i = 0;
    while (i < q.length && i < 64 && (q.charCodeAt(i) === 32 || q.charCodeAt(i) === 10 || q.charCodeAt(i) === 13 || q.charCodeAt(i) === 9)) i++;
    const head = q.slice(i, i + 12);
    return head.charCodeAt(0) === 123 || head.startsWith('query') || head.startsWith('mutation') ||
      head.startsWith('subscription') || head.startsWith('fragment');
  }
  // a persisted query carries no document at all
  return persistedHash(data) !== null && (data.variables !== undefined || data.operationName !== undefined || data.extensions !== undefined);
}

/**
 * @param {string} query GraphQL document
 * @param {object} lim { maxDepth, maxAliases, maxFields, maxDirectives, maxCost, maxTokens, defaultListSize,
 *                       introspection, variables, operationName, maxVariableBytes, maxVariableDepth }
 * @returns {{ok: true, depth: number, aliases: number, fields: number, directives: number, cost: number}|{ok: false, reason: string}}
 */
function analyze(query, lim) {
  const maxVarBytes = lim.maxVariableBytes > 0 ? lim.maxVariableBytes : DEFAULT_VAR_BYTES;
  const rawVars = normalizeVars(lim.variables, maxVarBytes);
  if (rawVars !== null) {
    const bad = checkVariables(rawVars, maxVarBytes, lim.maxVariableDepth > 0 ? lim.maxVariableDepth : DEFAULT_VAR_DEPTH);
    if (bad !== null) return { ok: false, reason: bad };
  }
  if (typeof query !== 'string') return okResult(0, 0, 0, 0, 0);
  const vars = rawVars !== null && typeof rawVars === 'object' ? rawVars : null;
  const tokens = lex(query, lim.maxTokens > 0 ? lim.maxTokens : DEFAULT_MAX_TOKENS);
  if (tokens === null) return { ok: false, reason: 'graphql.too-many-tokens' };
  const listSize = lim.defaultListSize > 0 ? lim.defaultListSize : DEFAULT_LIST_SIZE;
  const maxCost = lim.maxCost > 0 ? lim.maxCost : DEFAULT_MAX_COST;

  // First pass: locate definitions. A selection set is a "{ ... }" at parenthesis depth 0.
  const fragments = new Map(); // name -> { start, end } token range of its selection set
  const operations = [];
  let defaults = null; // $variable -> default value declared by an operation
  let i = 0;
  const n = tokens.length;
  const matchBrace = (start) => {
    let depth = 0;
    for (let k = start; k < n; k++) {
      const tk = tokens[k];
      if (tk.t === T_PUNCT) {
        if (tk.v === '{') depth++;
        else if (tk.v === '}') { if (--depth === 0) return k; }
      }
    }
    return -1;
  };
  // Defaults of a variable definition list, "query Op($n: Int = 50)".
  const readDefaults = (from, to) => {
    let cur = null;
    let k = from;
    while (k < to) {
      const tk = tokens[k];
      if (tk.t === T_PUNCT && tk.v === '$' && tokens[k + 1] !== undefined && tokens[k + 1].t === T_NAME) { cur = tokens[k + 1].v; k += 2; continue; }
      if (tk.t === T_PUNCT && tk.v === '=' && cur !== null && tokens[k + 1] !== undefined && tokens[k + 1].t === T_NUM) {
        const val = Number(tokens[k + 1].v);
        if (Number.isFinite(val)) {
          if (defaults === null) defaults = new Map();
          const prev = defaults.get(cur);
          if (prev === undefined || val > prev) defaults.set(cur, val);
        }
        cur = null;
        k += 2;
        continue;
      }
      k++;
    }
  };
  while (i < n) {
    const tk = tokens[i];
    if (tk.t === T_PUNCT && tk.v === '{') {
      const end = matchBrace(i);
      if (end === -1) return { ok: false, reason: 'graphql.unbalanced' };
      operations.push({ name: null, start: i, end });
      i = end + 1;
    } else if (tk.t === T_NAME && (tk.v === 'query' || tk.v === 'mutation' || tk.v === 'subscription' || tk.v === 'fragment')) {
      const isFragment = tk.v === 'fragment';
      const named = tokens[i + 1] !== undefined && tokens[i + 1].t === T_NAME ? tokens[i + 1].v : null;
      // skip to the selection set, passing over variable definitions "( ... )" and directives
      let k = i + 1;
      let paren = 0;
      while (k < n) {
        const x = tokens[k];
        if (x.t === T_PUNCT) {
          if (x.v === '(') paren++;
          else if (x.v === ')') paren--;
          else if (x.v === '{' && paren === 0) break;
        }
        k++;
      }
      if (k >= n) return { ok: false, reason: 'graphql.unbalanced' };
      const end = matchBrace(k);
      if (end === -1) return { ok: false, reason: 'graphql.unbalanced' };
      if (isFragment) { if (named !== null) fragments.set(named, { start: k, end }); } else { readDefaults(i + 1, k); operations.push({ name: named, start: k, end }); }
      i = end + 1;
    } else {
      i++;
    }
  }

  const wanted = typeof lim.operationName === 'string' && lim.operationName.length !== 0 ? lim.operationName : null;
  let only = null;
  if (wanted !== null) {
    for (let k = 0; k < operations.length; k++) { if (operations[k].name === wanted) { only = operations[k]; break; } }
  } else if (operations.length > 1) {
    return { ok: false, reason: 'graphql.ambiguous-operation' };
  }

  let aliases = 0;
  let fields = 0;
  let directives = 0;
  let biggestList = 0;
  let introspection = false;
  let cyclic = false;
  let overflow = false;
  let deepBail = false;
  let budget = WALK_BUDGET;
  const fragUnit = new Map(); // name -> { depth, cost } of the fragment at multiplier 1
  const visiting = new Set();
  const maxFields = lim.maxFields;

  /** Size an argument list implies for its field: an explicit page size, or a singular lookup. */
  const readArgs = (open, stop) => {
    let depth = 0;
    let size = null;
    let singular = false;
    let plural = false;
    let k = open;
    while (k <= stop) {
      const tk = tokens[k];
      if (tk.t === T_PUNCT) {
        const v = tk.v;
        if (v === '(' || v === '[' || v === '{') { depth++; k++; continue; }
        if (v === ')' || v === ']' || v === '}') { if (--depth === 0) return { size, singular, plural, end: k }; k++; continue; }
      }
      if (depth === 1 && tk.t === T_NAME && tokens[k + 1] !== undefined && tokens[k + 1].t === T_PUNCT && tokens[k + 1].v === ':') {
        const arg = tk.v;
        if (SIZE_ARGS.has(arg)) {
          const val = tokens[k + 2];
          let num = null;
          if (val !== undefined && val.t === T_NUM) num = Number(val.v);
          else if (val !== undefined && val.t === T_PUNCT && val.v === '$' && tokens[k + 3] !== undefined && tokens[k + 3].t === T_NAME) {
            const name = tokens[k + 3].v;
            num = varSize(vars, name);
            if (num === null && defaults !== null) { const d = defaults.get(name); if (d !== undefined) num = d; }
          }
          const s = num === null || !Number.isFinite(num) ? listSize : clampSize(num);
          if (size === null || s > size) size = s;
        } else if (ID_ARGS.has(arg)) singular = true;
        else if (LIST_ARGS.has(arg)) plural = true;
        k += 2;
        continue;
      }
      k++;
    }
    return { size, singular, plural, end: stop };
  };

  /** Skip a directive and its arguments. */
  const skipDirective = (at, stop) => {
    let k = at + 1;
    if (k <= stop && tokens[k] !== undefined && tokens[k].t === T_NAME) k++;
    if (k <= stop && tokens[k] !== undefined && tokens[k].t === T_PUNCT && tokens[k].v === '(') k = readArgs(k, stop).end + 1;
    return k;
  };

  /**
   * Walk one selection set, from its "{" at start up to its matching "}", never past end.
   * @returns {{depth: number, cost: number, end: number}} nesting, estimated resolutions under the given multiplier, closing token
   */
  const walk = (start, end, mult, level) => {
    if (level > DEPTH_CEIL) { deepBail = true; return { depth: level, cost: 0, end }; }
    let depth = 1;
    let cost = 0;
    let k = start + 1;
    while (k < end) {
      if (--budget <= 0) { overflow = true; return { depth, cost, end: k }; }
      const tk = tokens[k];
      if (tk.t === T_PUNCT) {
        if (tk.v === '}') return { depth, cost, end: k };
        if (tk.v === '@') { directives++; k = skipDirective(k, end); continue; }
        k++;
        continue;
      }
      if (tk.t === T_SPREAD) {
        const next = tokens[k + 1];
        if (next !== undefined && next.t === T_NAME && next.v !== 'on') { // fragment spread: merged into this set
          const unit = fragmentUnit(next.v, level);
          if (deepBail) return { depth, cost, end };
          if (unit.depth > depth) depth = unit.depth;
          cost += mult * unit.cost;
          if (cost > COST_CEIL) cost = COST_CEIL;
          k += 2;
          continue;
        }
        // inline fragment, with or without a type condition
        let j = k + 1;
        if (next !== undefined && next.t === T_NAME && next.v === 'on') j = k + 3;
        while (j < end && !(tokens[j].t === T_PUNCT && tokens[j].v === '{')) {
          if (tokens[j].t === T_PUNCT && tokens[j].v === '@') { directives++; j = skipDirective(j, end); continue; }
          j++;
        }
        if (j >= end) { k = end; continue; }
        const inner = walk(j, end, mult, level + 1);
        if (inner.depth > depth) depth = inner.depth;
        cost += inner.cost;
        if (cost > COST_CEIL) cost = COST_CEIL;
        if (overflow || deepBail) return { depth, cost, end };
        k = inner.end + 1;
        continue;
      }
      if (tk.t !== T_NAME) { k++; continue; }

      // field, optionally with an alias
      let name = tk.v;
      k++;
      if (tokens[k] !== undefined && tokens[k].t === T_PUNCT && tokens[k].v === ':' && tokens[k + 1] !== undefined && tokens[k + 1].t === T_NAME) {
        aliases++;
        name = tokens[k + 1].v;
        k += 2;
      }
      fields++;
      if (name === '__schema' || name === '__type') introspection = true;
      if (fields > maxFields) { overflow = true; return { depth, cost, end }; }
      let size = null;
      let singular = false;
      let plural = false;
      if (tokens[k] !== undefined && tokens[k].t === T_PUNCT && tokens[k].v === '(') {
        const args = readArgs(k, end);
        size = args.size;
        singular = args.singular;
        plural = args.plural;
        if (size !== null && size > biggestList) biggestList = size;
        k = args.end + 1;
      }
      while (k < end && tokens[k].t === T_PUNCT && tokens[k].v === '@') { directives++; k = skipDirective(k, end); }
      const composite = k < end && tokens[k].t === T_PUNCT && tokens[k].v === '{';
      // No page size given: a field that reads like a list still costs a page, anything else resolves once.
      if (size === null) size = composite && !singular && (plural || LIST_NAMES.has(name) || looksPlural(name)) ? listSize : 1;
      let effective = mult * size;
      if (effective > COST_CEIL) effective = COST_CEIL;
      cost += effective;
      if (cost > COST_CEIL) cost = COST_CEIL;
      if (!composite) continue;
      const inner = walk(k, end, effective, level + 1);
      if (1 + inner.depth > depth) depth = 1 + inner.depth;
      cost += inner.cost;
      if (cost > COST_CEIL) cost = COST_CEIL;
      if (overflow || deepBail) return { depth, cost, end };
      k = inner.end + 1;
    }
    return { depth, cost, end };
  };

  /** Depth and cost of a fragment at multiplier 1; cost is linear in the multiplier, so this memoises. */
  const fragmentUnit = (name, level) => {
    const hit = fragUnit.get(name);
    if (hit !== undefined) return hit;
    const f = fragments.get(name);
    if (f === undefined) return { depth: 0, cost: 0, end: 0 };
    if (visiting.has(name)) { cyclic = true; return { depth: 0, cost: 0, end: 0 }; }
    visiting.add(name);
    const unit = walk(f.start, f.end, 1, level + 1);
    visiting.delete(name);
    if (!deepBail) fragUnit.set(name, unit);
    return unit;
  };

  let depth = 0;
  let cost = 0;
  if (only !== null) {
    const r = walk(only.start, only.end, 1, 1);
    depth = r.depth;
    cost = r.cost;
  } else {
    for (let k = 0; k < operations.length; k++) {
      const op = operations[k];
      const r = walk(op.start, op.end, 1, 1);
      if (r.depth > depth) depth = r.depth;
      cost += r.cost;
      if (cost > COST_CEIL) cost = COST_CEIL;
      if (overflow || deepBail) break;
    }
  }

  if (cyclic) return { ok: false, reason: 'graphql.fragment-cycle' };
  if (deepBail || depth > lim.maxDepth) return { ok: false, reason: 'graphql.too-deep' };
  if (aliases > lim.maxAliases) return { ok: false, reason: 'graphql.too-many-aliases' };
  if (fields > maxFields) return { ok: false, reason: 'graphql.too-many-fields' };
  if (directives > lim.maxDirectives) return { ok: false, reason: 'graphql.too-many-directives' };
  if (introspection && !introspectionAllowed(lim.introspection)) return { ok: false, reason: 'graphql.introspection' };
  // A single page nobody asks for by hand: one field that claims hundreds of thousands of rows.
  if (lim.maxListSize > 0 && biggestList > lim.maxListSize) return { ok: false, reason: 'graphql.list-too-large' };
  if (overflow || cost > maxCost) return { ok: false, reason: 'graphql.too-costly' };
  const r = okResult(depth, aliases, fields, directives, cost);
  r.listSize = biggestList;
  return r;
}

/**
 * Analyse a whole GraphQL request body: the document, its variables, the chosen
 * operation and any persisted-query reference.
 * @param {object} op { query, variables, operationName, extensions }
 * @param {object} lim graphql limits, plus { persistedOnly }
 * @returns {{ok: true, depth: number, aliases: number, fields: number, directives: number, cost: number, persisted: boolean}|{ok: false, reason: string}}
 */
function analyzeOperation(op, lim) {
  if (op === null || typeof op !== 'object' || Array.isArray(op)) return okResult(0, 0, 0, 0, 0);
  const hash = persistedHash(op);
  if (lim.persistedOnly === true && hash === null) return { ok: false, reason: 'graphql.persisted-only' };
  if (typeof op.query !== 'string' || op.query.length === 0) {
    const maxVarBytes = lim.maxVariableBytes > 0 ? lim.maxVariableBytes : DEFAULT_VAR_BYTES;
    const vars = normalizeVars(op.variables, maxVarBytes);
    if (vars !== null) {
      const bad = checkVariables(vars, maxVarBytes, lim.maxVariableDepth > 0 ? lim.maxVariableDepth : DEFAULT_VAR_DEPTH);
      if (bad !== null) return { ok: false, reason: bad };
    }
    const r = okResult(0, 0, 0, 0, 0);
    r.persisted = hash !== null;
    return r;
  }
  const sub = Object.assign({}, lim, {
    variables: op.variables,
    operationName: typeof op.operationName === 'string' && op.operationName.length !== 0 ? op.operationName : lim.operationName
  });
  const r = analyze(op.query, sub);
  if (r.ok) r.persisted = hash !== null;
  return r;
}

module.exports = { analyze, analyzeOperation, looksGraphql };
