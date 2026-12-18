'use strict';

/**
 * Token and cost accounting.
 *
 * A model run costs money and a prompt that is too large costs money twice: it
 * is paid for and then refused by the provider. Nothing here talks to a
 * tokenizer - a BPE table would be megabytes and a dependency - so the count is
 * an estimate from character classes, in one pass, typically within ten percent
 * of cl100k/o200k for prose, code, JSON and CJK.
 *
 * Prices are a plain table with a date on it. They go out of date; keep them in
 * one place and an unknown model simply has no cost, never an error.
 */

const { WindowCounter } = require('../ratelimit');
const { parseDuration } = require('../util');

const PER_MESSAGE_TOKENS = 4;
const IMAGE_TOKENS = 765;
const MAX_PARTS = 4096;

// Characters a tokenizer treats as part of a word.
function isWordChar(c) {
  return (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95 || c === 39;
}

function isDigit(c) {
  return c >= 48 && c <= 57;
}

/** Kana, Hangul and the CJK ideograph blocks: roughly one token per character. */
function isCjk(c) {
  return (c >= 0x3040 && c <= 0x30ff) || (c >= 0x3400 && c <= 0x4dbf) || (c >= 0x4e00 && c <= 0x9fff) ||
    (c >= 0xac00 && c <= 0xd7af) || (c >= 0xf900 && c <= 0xfaff) || (c >= 0xff66 && c <= 0xff9d);
}

/**
 * Estimated tokens for a piece of text.
 * Word runs cost length/4.5 + 0.2 (a leading space is part of the token), digit runs are split in
 * threes, a run of punctuation grows sublinearly, a single space is free, CJK is one per character
 * and anything outside the basic plane (emoji) is two.
 */
function countText(s) {
  const n = s.length;
  let total = 0;
  let i = 0;
  while (i < n) {
    const c = s.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12) {
      let j = i + 1;
      while (j < n) {
        const d = s.charCodeAt(j);
        if (d !== 32 && d !== 9 && d !== 10 && d !== 13 && d !== 11 && d !== 12) break;
        j++;
      }
      const len = j - i;
      if (len > 1) total += 0.4 + (len - 1) / 4;
      i = j;
      continue;
    }
    if (isWordChar(c)) {
      let j = i + 1;
      let digits = isDigit(c) ? 1 : 0;
      while (j < n && isWordChar(s.charCodeAt(j))) { if (isDigit(s.charCodeAt(j))) digits++; j++; }
      const len = j - i;
      total += digits === len ? Math.ceil(len / 3) : Math.max(1, len / 4.5 + 0.2);
      i = j;
      continue;
    }
    if (c < 128) {
      let j = i + 1;
      while (j < n) {
        const d = s.charCodeAt(j);
        if (d < 128 && !isWordChar(d) && d > 32) j++; else break;
      }
      // A run of punctuation merges heavily ("\":[\"" is one token), so it grows slower than its length.
      total += Math.max(0.6, (j - i) * 0.35);
      i = j;
      continue;
    }
    if (c >= 0xd800 && c <= 0xdbff) { total += 2; i += 2; continue; }
    if (isCjk(c)) {
      let j = i + 1;
      while (j < n && isCjk(s.charCodeAt(j))) j++;
      total += j - i;
      i = j;
      continue;
    }
    // Other scripts (Cyrillic, Greek, Arabic, accented Latin) sit between one and two characters per token.
    let j = i + 1;
    while (j < n) {
      const d = s.charCodeAt(j);
      if (d < 128 || (d >= 0xd800 && d <= 0xdbff) || isCjk(d)) break;
      j++;
    }
    total += (j - i) * 0.6;
    i = j;
  }
  return total;
}

function countPart(part, imageCost) {
  if (part === null || part === undefined) return 0;
  if (typeof part === 'string') return countText(part);
  if (typeof part !== 'object') return countText(String(part));
  const type = typeof part.type === 'string' ? part.type : '';
  if (type === 'image_url' || type === 'input_image' || type === 'image' || part.image_url !== undefined || part.source !== undefined) return imageCost;
  if (typeof part.text === 'string') return countText(part.text);
  if (typeof part.content === 'string') return countText(part.content);
  if (Array.isArray(part.content)) return countParts(part.content, imageCost);
  if (typeof part.input === 'string') return countText(part.input);
  if (part.arguments !== undefined) return countText(typeof part.arguments === 'string' ? part.arguments : safeJson(part.arguments));
  return countText(safeJson(part));
}

function countParts(parts, imageCost) {
  let total = 0;
  for (let i = 0; i < parts.length && i < MAX_PARTS; i++) total += countPart(parts[i], imageCost);
  return total;
}

function safeJson(value) {
  try { return JSON.stringify(value) || ''; } catch (_) { return ''; }
}

function countMessage(msg, imageCost, perMessage) {
  // `perMessage` covers the chat template's framing and the role token.
  let total = perMessage;
  if (typeof msg.name === 'string') total += countText(msg.name) + 1;
  const content = msg.content;
  if (typeof content === 'string') total += countText(content);
  else if (Array.isArray(content)) total += countParts(content, imageCost);
  else if (content !== null && content !== undefined) total += countPart(content, imageCost);
  if (Array.isArray(msg.tool_calls)) total += countParts(msg.tool_calls, imageCost);
  else if (Array.isArray(msg.toolCalls)) total += countParts(msg.toolCalls, imageCost);
  return total;
}

/**
 * Estimate the tokens in a string, a message or a list of messages.
 * @param {string|object|Array} input
 * @param {object} [opts] { images: { cost: 765 }, perMessage: 4 }
 * @returns {number} integer estimate
 */
function estimateTokens(input, opts) {
  const o = opts || {};
  const imageCost = o.images && typeof o.images.cost === 'number' ? o.images.cost : IMAGE_TOKENS;
  const perMessage = typeof o.perMessage === 'number' ? o.perMessage : PER_MESSAGE_TOKENS;
  if (input === null || input === undefined) return 0;
  let total = 0;
  if (typeof input === 'string') total = countText(input);
  else if (Array.isArray(input)) {
    for (let i = 0; i < input.length && i < MAX_PARTS; i++) {
      const item = input[i];
      if (typeof item === 'string') total += countText(item) + perMessage;
      else if (item !== null && typeof item === 'object') {
        total += item.role !== undefined || item.content !== undefined ? countMessage(item, imageCost, perMessage) : countPart(item, imageCost);
      }
    }
  } else if (typeof input === 'object') {
    if (Array.isArray(input.messages)) return estimateTokens(input.messages, opts);
    total = input.role !== undefined || input.content !== undefined ? countMessage(input, imageCost, perMessage) : countPart(input, imageCost);
  } else total = countText(String(input));
  const rounded = Math.round(total);
  return rounded === 0 && total > 0 ? 1 : rounded;
}

// ---------------------------------------------------------------------------------------------
// Prices
// ---------------------------------------------------------------------------------------------

/** The day the table below was last checked against the providers' public price lists. */
const PRICES_AS_OF = '2025-12-01';

/**
 * USD per million tokens, list price, standard (non-batch) tier.
 * `cached` is the discounted rate for input the provider served from its prompt cache.
 * One table, one date: update both together.
 */
// No prototype: the model name comes from the caller, and "__proto__", "constructor" and
// "toString" would all resolve to something and be reported as a known price, which makes the
// cost NaN and charges the request nothing against the spend limit.
const MODEL_PRICES = Object.assign(Object.create(null), {
  // OpenAI
  'gpt-5': { input: 1.25, output: 10, cached: 0.125 },
  'gpt-5-mini': { input: 0.25, output: 2, cached: 0.025 },
  'gpt-5-nano': { input: 0.05, output: 0.4, cached: 0.005 },
  'gpt-4.1': { input: 2, output: 8, cached: 0.5 },
  'gpt-4.1-mini': { input: 0.4, output: 1.6, cached: 0.1 },
  'gpt-4.1-nano': { input: 0.1, output: 0.4, cached: 0.025 },
  'gpt-4o': { input: 2.5, output: 10, cached: 1.25 },
  'gpt-4o-mini': { input: 0.15, output: 0.6, cached: 0.075 },
  'gpt-4-turbo': { input: 10, output: 30, cached: 10 },
  'gpt-3.5-turbo': { input: 0.5, output: 1.5, cached: 0.5 },
  'o3': { input: 2, output: 8, cached: 0.5 },
  'o3-mini': { input: 1.1, output: 4.4, cached: 0.55 },
  'o4-mini': { input: 1.1, output: 4.4, cached: 0.275 },
  // Anthropic
  'claude-opus-4': { input: 15, output: 75, cached: 1.5 },
  'claude-sonnet-4': { input: 3, output: 15, cached: 0.3 },
  'claude-haiku-4': { input: 1, output: 5, cached: 0.1 },
  'claude-3-7-sonnet': { input: 3, output: 15, cached: 0.3 },
  'claude-3-5-sonnet': { input: 3, output: 15, cached: 0.3 },
  'claude-3-5-haiku': { input: 0.8, output: 4, cached: 0.08 },
  'claude-3-opus': { input: 15, output: 75, cached: 1.5 },
  'claude-3-haiku': { input: 0.25, output: 1.25, cached: 0.03 },
  // Google
  'gemini-2.5-pro': { input: 1.25, output: 10, cached: 0.31 },
  'gemini-2.5-flash': { input: 0.3, output: 2.5, cached: 0.075 },
  'gemini-2.5-flash-lite': { input: 0.1, output: 0.4, cached: 0.025 },
  'gemini-2.0-flash': { input: 0.1, output: 0.4, cached: 0.025 },
  // Mistral
  'mistral-large': { input: 2, output: 6, cached: 2 },
  'mistral-medium': { input: 0.4, output: 2, cached: 0.4 },
  'mistral-small': { input: 0.1, output: 0.3, cached: 0.1 },
  'ministral-8b': { input: 0.1, output: 0.1, cached: 0.1 },
  'codestral': { input: 0.3, output: 0.9, cached: 0.3 },
  // Meta Llama, typical hosted price
  'llama-4-maverick': { input: 0.2, output: 0.6, cached: 0.2 },
  'llama-4-scout': { input: 0.11, output: 0.34, cached: 0.11 },
  'llama-3.3-70b': { input: 0.6, output: 0.6, cached: 0.6 },
  'llama-3.1-405b': { input: 3, output: 3, cached: 3 },
  'llama-3.1-8b': { input: 0.05, output: 0.08, cached: 0.05 }
});

/** Written the way a name looks after normalizeModel(), so the date and "-latest" are already gone. */
const ALIASES = Object.assign(Object.create(null), {
  'chatgpt-4o': 'gpt-4o',
  'claude-3.5-sonnet': 'claude-3-5-sonnet',
  'claude-3.5-haiku': 'claude-3-5-haiku',
  'claude-3.7-sonnet': 'claude-3-7-sonnet',
  'claude-4-opus': 'claude-opus-4',
  'claude-4-sonnet': 'claude-sonnet-4',
  'claude-4-haiku': 'claude-haiku-4',
  'llama3.3-70b': 'llama-3.3-70b',
  'llama3.1-405b': 'llama-3.1-405b',
  'llama3.1-8b': 'llama-3.1-8b',
  'gemini-flash': 'gemini-2.5-flash',
  'gemini-pro': 'gemini-2.5-pro'
});

const PRICE_KEYS = Object.keys(MODEL_PRICES).sort((a, b) => b.length - a.length);
const PROVIDER_PREFIXES = ['anthropic.', 'openai.', 'meta.', 'mistral.', 'google.', 'us.', 'eu.', 'apac.'];

/** Strip the provider prefix, the deployment suffix and the date a provider pins to a model id. */
function normalizeModel(name) {
  let s = String(name).trim().toLowerCase();
  if (s.length === 0 || s.length > 200) return '';
  const slash = s.lastIndexOf('/');
  if (slash !== -1) s = s.slice(slash + 1);
  for (let pass = 0; pass < 4; pass++) {
    const before = s;
    for (const prefix of PROVIDER_PREFIXES) if (s.startsWith(prefix)) { s = s.slice(prefix.length); break; }
    if (s === before) break;
  }
  const colon = s.indexOf(':');
  if (colon > 0) s = s.slice(0, colon);
  s = s.replace(/-v\d+(?:-\d+)?$/, '').replace(/@\d{6,8}$/, '').replace(/-\d{4}-\d{2}-\d{2}$/, '').replace(/-\d{6,8}$/, '')
    .replace(/-(?:latest|preview|exp|thinking|instruct|chat)$/, '');
  if (s.startsWith('meta-llama-')) s = 'llama-' + s.slice(11);
  return s;
}

/**
 * Find the price entry for a model name, accepting dated and provider-prefixed ids.
 * @returns {{model: string, input: number, output: number, cached: number}|null} null when unknown
 */
function resolveModel(name) {
  if (typeof name !== 'string' && typeof name !== 'number') return null;
  const s = normalizeModel(name);
  if (s === '') return null;
  const direct = MODEL_PRICES[s];
  if (direct !== undefined) return { model: s, input: direct.input, output: direct.output, cached: direct.cached };
  const aliased = ALIASES[s];
  if (aliased !== undefined) {
    const p = MODEL_PRICES[aliased];
    return { model: aliased, input: p.input, output: p.output, cached: p.cached };
  }
  for (let i = 0; i < PRICE_KEYS.length; i++) {
    const key = PRICE_KEYS[i];
    if (s.startsWith(key) && (s.length === key.length || !isWordChar(s.charCodeAt(key.length)))) {
      const p = MODEL_PRICES[key];
      return { model: key, input: p.input, output: p.output, cached: p.cached };
    }
  }
  for (const alias of Object.keys(ALIASES)) {
    if (s.startsWith(alias) && (s.length === alias.length || !isWordChar(s.charCodeAt(alias.length)))) {
      const p = MODEL_PRICES[ALIASES[alias]];
      return { model: ALIASES[alias], input: p.input, output: p.output, cached: p.cached };
    }
  }
  return null;
}

function round(usd) {
  return Math.round(usd * 1e10) / 1e10;
}

function count(v) {
  return typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : 0;
}

/**
 * What a call cost, from its token counts.
 * `cachedInputTokens` is the part of `inputTokens` the provider served from its cache.
 * @returns {{usd: number, input: number, output: number, model: string|null, known: boolean}}
 */
function costOf(usage) {
  const u = usage || {};
  const price = resolveModel(u.model);
  const inputTokens = count(u.inputTokens !== undefined ? u.inputTokens : u.promptTokens);
  const outputTokens = count(u.outputTokens !== undefined ? u.outputTokens : u.completionTokens);
  const cachedTokens = Math.min(count(u.cachedInputTokens !== undefined ? u.cachedInputTokens : u.cachedTokens), inputTokens);
  if (price === null) return { usd: 0, input: 0, output: 0, model: null, known: false };
  const input = round(((inputTokens - cachedTokens) * price.input + cachedTokens * price.cached) / 1e6);
  const output = round((outputTokens * price.output) / 1e6);
  return { usd: round(input + output), input, output, model: price.model, known: true };
}

// ---------------------------------------------------------------------------------------------
// Budgets
// ---------------------------------------------------------------------------------------------

const USD_SCALE = 1e6;

/**
 * A spend limit per key and sliding window, on top of the rate limiter's counter.
 * USD amounts are kept internally in millionths of a dollar so that the counter only ever
 * carries integers; token amounts are used as they are.
 */
class CostBudget {
  /** @param {object} opts { limit, window: '1h'|3600000, by: 'usd'|'tokens', maxKeys: 10000 } */
  constructor(opts) {
    const o = opts || {};
    const limit = typeof o.limit === 'number' ? o.limit : 0;
    if (!(limit > 0)) throw new TypeError('ironwall: CostBudget needs a positive limit');
    this.by = o.by === 'tokens' ? 'tokens' : 'usd';
    this.scale = this.by === 'usd' ? USD_SCALE : 1;
    this.limit = limit;
    // Accepts a number of milliseconds or a duration such as '1h', like every other limit.
    this.windowMs = o.window !== undefined ? parseDuration(o.window, 3600000) : (o.windowMs !== undefined ? parseDuration(o.windowMs, 3600000) : 3600000);
    this.counter = new WindowCounter(this.windowMs, typeof o.maxKeys === 'number' ? o.maxKeys : 10000);
    this.scaledLimit = Math.round(limit * this.scale);
  }

  /**
   * Charge `amount` to `key`. A charge that would cross the limit is refused and not counted.
   * @returns {{allowed: boolean, used: number, remaining: number, resetMs: number}}
   */
  consume(key, amount, now) {
    const t = now === undefined ? Date.now() : now;
    const cost = Math.max(0, Math.round(count(amount) * this.scale));
    const r = this.counter.hit(String(key), this.scaledLimit, t, cost);
    const used = r.allowed ? r.count : this.counter.peek(String(key), t);
    return this._shape(r.allowed, used, r.resetMs);
  }

  /** @returns {{allowed: boolean, used: number, remaining: number, resetMs: number}} */
  peek(key, now) {
    const t = now === undefined ? Date.now() : now;
    const used = this.counter.peek(String(key), t);
    return this._shape(used < this.scaledLimit, used, this.windowMs - (t % this.windowMs));
  }

  _shape(allowed, scaledUsed, resetMs) {
    const used = scaledUsed / this.scale;
    const remaining = Math.max(0, (this.scaledLimit - scaledUsed) / this.scale);
    return {
      allowed,
      used: this.by === 'usd' ? round(used) : Math.round(used),
      remaining: this.by === 'usd' ? round(remaining) : Math.round(remaining),
      resetMs
    };
  }

  reset(key) { this.counter.reset(String(key)); }

  sweep(now) { this.counter.sweep(now === undefined ? Date.now() : now); }

  get size() { return this.counter.size; }
}

// ---------------------------------------------------------------------------------------------
// Per-request limits
// ---------------------------------------------------------------------------------------------

/**
 * Check a request against per-request token caps before it is sent to the model.
 * @param {object} req { messages, model, maxInputTokens, maxOutputTokens, outputTokens }
 * @returns {{ok: boolean, id: string|null, detail: string, inputTokens: number, outputTokens: number, model: string|null}}
 */
function guardRequest(req) {
  const r = req || {};
  const inputTokens = estimateTokens(r.messages !== undefined ? r.messages : r.input, r);
  const requested = count(r.outputTokens !== undefined ? r.outputTokens : (r.maxTokens !== undefined ? r.maxTokens : r.max_tokens));
  const maxIn = count(r.maxInputTokens);
  const maxOut = count(r.maxOutputTokens);
  const price = r.model !== undefined ? resolveModel(r.model) : null;
  const model = price === null ? null : price.model;
  if (maxIn !== 0 && inputTokens > maxIn) {
    return { ok: false, id: 'llm.input-too-large', detail: inputTokens + ' estimated input tokens, limit ' + maxIn, inputTokens, outputTokens: requested, model };
  }
  if (maxOut !== 0 && requested > maxOut) {
    return { ok: false, id: 'llm.output-too-large', detail: requested + ' requested output tokens, limit ' + maxOut, inputTokens, outputTokens: requested, model };
  }
  return { ok: true, id: null, detail: '', inputTokens, outputTokens: requested, model };
}

module.exports = { estimateTokens, MODEL_PRICES, PRICES_AS_OF, resolveModel, costOf, CostBudget, guardRequest };
