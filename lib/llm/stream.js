'use strict';

/**
 * Guards model output in the shape chat endpoints actually ship it: a token
 * stream.
 *
 * Scanning a chunk on its own is useless, because the interesting payload is
 * never delivered in one piece: "https://collector/?d=" arrives in one token
 * and the conversation in the next. So this keeps a bounded tail and only
 * releases text that can no longer be the start of something it has not seen
 * the end of - a URL still missing its closing paren, a tag still missing its
 * ">", a token still missing its trailing space stay in the buffer.
 *
 * SSE framing is understood rather than treated as text: events are split on
 * the blank line, `data:` payloads are JSON-parsed in the common OpenAI and
 * Anthropic delta shapes and only the decoded delta text is scanned, so the
 * framing is never mistaken for content and never rewritten unless redaction
 * actually changed something.
 */

const { Transform } = require('stream');
const { StringDecoder } = require('string_decoder');
const { scanOutput, sanitizeOutput } = require('./output');

const DEFAULT_LOOKBEHIND = 2048;
const DEFAULT_STEP = 256;
const MIN_LOOKBEHIND = 64;
const MAX_LOOKBEHIND = 65536;
const MAX_FINDINGS = 200;
const SEEN_CAP = 512;
const MAX_PENDING = 4096;
const DONE = '[DONE]';

/** The last whitespace before `nominal` that is not inside an unterminated construct. */
function safeCut(buf, nominal) {
  if (nominal <= 0) return 0;
  let cut = 0;
  for (let i = nominal - 1; i >= 0; i--) {
    const c = buf.charCodeAt(i);
    if (c === 32 || c === 10 || c === 9 || c === 13) { cut = i + 1; break; }
  }
  if (cut === 0) return 0;
  cut = beforeUnclosed(buf, cut, '<', '>');
  cut = beforeUnclosed(buf, cut, '(', ')');
  cut = beforeUnclosed(buf, cut, '[', ']');
  return trimSurrogate(buf, cut);
}

function beforeUnclosed(buf, cut, open, close) {
  if (cut <= 0) return cut;
  const o = buf.lastIndexOf(open, cut - 1);
  if (o === -1 || buf.indexOf(close, o) !== -1) return cut;
  return o;
}

/** Never release a high surrogate whose pair has not arrived. */
function trimSurrogate(buf, cut) {
  if (cut <= 0) return 0;
  const c = buf.charCodeAt(cut - 1);
  return c >= 0xd800 && c <= 0xdbff ? cut - 1 : cut;
}

/**
 * The text slots of a streaming delta object, for the shapes the common SDKs
 * emit: OpenAI chat (`choices[].delta.content`), OpenAI completions
 * (`choices[].text`), OpenAI responses (`delta` as a string), Anthropic
 * content blocks (`delta.text`, `content_block.text`).
 */
function deltaSlots(obj) {
  const slots = [];
  if (obj === null || typeof obj !== 'object') return slots;
  const d = obj.delta;
  if (typeof d === 'string') slots.push({ text: d, set: (v) => { obj.delta = v; } });
  else if (d !== null && typeof d === 'object') {
    if (typeof d.text === 'string') slots.push({ text: d.text, set: (v) => { d.text = v; } });
    if (typeof d.content === 'string') slots.push({ text: d.content, set: (v) => { d.content = v; } });
  }
  const cb = obj.content_block;
  if (cb !== null && typeof cb === 'object' && typeof cb.text === 'string') slots.push({ text: cb.text, set: (v) => { cb.text = v; } });
  const choices = obj.choices;
  if (Array.isArray(choices)) {
    for (let i = 0; i < choices.length; i++) {
      const c = choices[i];
      if (c === null || typeof c !== 'object') continue;
      const cd = c.delta;
      if (cd !== null && typeof cd === 'object' && typeof cd.content === 'string') slots.push({ text: cd.content, set: (v) => { cd.content = v; } });
      if (typeof c.text === 'string') slots.push({ text: c.text, set: (v) => { c.text = v; } });
      const cm = c.message;
      if (cm !== null && typeof cm === 'object' && typeof cm.content === 'string') slots.push({ text: cm.content, set: (v) => { cm.content = v; } });
    }
  }
  if (slots.length === 0 && typeof obj.text === 'string') slots.push({ text: obj.text, set: (v) => { obj.text = v; } });
  return slots;
}

function applySlots(slots, text) {
  slots[0].set(text);
  for (let i = 1; i < slots.length; i++) slots[i].set('');
}

/** One SSE event: its exact bytes, its decoded delta text and how to put new text back. */
function parseEvent(raw, body) {
  const sep = raw.slice(body.length);
  const eol = body.indexOf('\r\n') !== -1 ? '\r\n' : '\n';
  const lines = body.split(/\r?\n/);
  const data = [];
  const at = [];
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (!l.startsWith('data:')) continue;
    let v = l.slice(5);
    if (v.charCodeAt(0) === 32) v = v.slice(1);
    data.push(v);
    at.push(i);
  }
  if (at.length === 0) return { raw, text: '', rebuild: null };
  const payload = data.join('\n');
  if (payload.length === 0 || payload.trim() === DONE) return { raw, text: '', rebuild: null };

  const rebuild = (dataLines) => {
    const out = [];
    for (let i = 0; i < lines.length; i++) {
      if (i === at[0]) { for (let k = 0; k < dataLines.length; k++) out.push('data: ' + dataLines[k]); continue; }
      if (at.indexOf(i) !== -1) continue;
      out.push(lines[i]);
    }
    return out.join(eol) + sep;
  };

  const first = payload.charCodeAt(0);
  if (first === 123 || first === 91) {
    let obj = null;
    try { obj = JSON.parse(payload); } catch (_) { obj = null; }
    if (obj !== null) {
      const slots = deltaSlots(obj);
      if (slots.length === 0) return { raw, text: '', rebuild: null };
      let text = '';
      for (let i = 0; i < slots.length; i++) text += slots[i].text;
      return { raw, text, rebuild: (t) => { applySlots(slots, t); return rebuild([JSON.stringify(obj)]); } };
    }
  }
  return { raw, text: payload, rebuild: (t) => rebuild(t.split('\n')) };
}

/**
 * Stateful guard over a token stream.
 *
 * `push` returns only the text that is safe to release; `end` flushes the rest.
 * In 'block' mode nothing is released from the first finding onwards, so the
 * caller can destroy the response instead of completing a poisoned answer.
 */
class StreamGuard {
  /** @param {object} [opts] { mode, lookbehind, sse, onFinding, onBlocked, ...scanOutput options } */
  constructor(opts) {
    const o = opts || {};
    this.opts = o;
    this.mode = o.mode === 'redact' || o.mode === 'block' ? o.mode : 'monitor';
    let look = typeof o.lookbehind === 'number' && o.lookbehind > 0 ? Math.floor(o.lookbehind) : DEFAULT_LOOKBEHIND;
    if (look < MIN_LOOKBEHIND) look = MIN_LOOKBEHIND;
    if (look > MAX_LOOKBEHIND) look = MAX_LOOKBEHIND;
    this.lookbehind = look;
    this.max = Math.max(look * 8, 16384);
    let step = typeof o.scanEvery === 'number' && o.scanEvery > 0 ? Math.floor(o.scanEvery) : DEFAULT_STEP;
    if (step > look) step = look;
    this.step = step;
    this.scanned = 0;
    this.sse = o.sse === true;
    this.findings = [];
    this.blocked = false;
    this.ended = false;
    this.objects = false;
    this.text = '';
    this.offset = 0;
    this.done = 0;
    this.frame = '';
    this.pending = [];
    this.held = 0;
    this.decoder = null;
    this.seen = new Set();
  }

  _decode(chunk) {
    if (typeof chunk === 'string') return chunk;
    if (this.decoder === null) this.decoder = new StringDecoder('utf8');
    if (Buffer.isBuffer(chunk)) return this.decoder.write(chunk);
    if (ArrayBuffer.isView(chunk)) return this.decoder.write(Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength));
    return String(chunk);
  }

  /**
   * Scan the whole retained buffer, reporting each distinct finding once.
   * Returns null when the buffer has not grown enough to be worth a rescan,
   * which also holds the release back: nothing is ever emitted unscanned.
   */
  _detect(force) {
    if (!this.ended && force !== true && this.text.length - this.scanned < this.step) return null;
    this.scanned = this.text.length;
    if (this.text.length === 0) return [];
    const r = scanOutput(this.text, this.opts);
    const fresh = [];
    for (let i = 0; i < r.findings.length; i++) {
      const f = r.findings[i];
      const index = this.offset + f.index;
      const key = f.id + ':' + index;
      if (this.seen.has(key)) continue;
      if (this.seen.size >= SEEN_CAP) this.seen.clear();
      this.seen.add(key);
      const finding = { id: f.id, match: f.match, index };
      fresh.push(finding);
      if (this.findings.length < MAX_FINDINGS) this.findings.push(finding);
      if (typeof this.opts.onFinding === 'function') this.opts.onFinding(finding);
    }
    if (fresh.length !== 0 && this.mode === 'block' && !this.blocked) {
      this.blocked = true;
      if (typeof this.opts.onBlocked === 'function') this.opts.onBlocked(fresh[0]);
    }
    return fresh;
  }

  /** How much of the buffer may be released, as an index into `this.text`. */
  _cut() {
    if (this.ended) return this.text.length;
    const len = this.text.length;
    let cut = safeCut(this.text, len - this.lookbehind);
    if (cut < this.done) cut = this.done;
    if (len > this.max && cut < len - this.lookbehind) cut = trimSurrogate(this.text, len - this.lookbehind);
    return cut < this.done ? this.done : cut;
  }

  /** Drop buffer that is released and older than the lookbehind window. */
  _trim() {
    const trim = this.done - this.lookbehind;
    if (trim <= 0) return;
    this.text = this.text.slice(trim);
    this.offset += trim;
    this.done -= trim;
    this.scanned -= trim;
  }

  _pushText() {
    const fresh = this._detect();
    if (fresh === null) return { out: '', findings: [], blocked: false };
    if (this.blocked) { this.text = ''; this.done = 0; this.scanned = 0; return { out: '', findings: fresh, blocked: true }; }
    const cut = this._cut();
    const out = cut > this.done ? this.text.slice(this.done, cut) : '';
    this.done = cut;
    this._trim();
    return { out: out.length !== 0 && this.mode === 'redact' ? sanitizeOutput(out, this.opts).text : out, findings: fresh, blocked: false };
  }

  _addPart(part) {
    part.start = this.offset + this.text.length;
    this.text += part.text;
    part.end = this.offset + this.text.length;
    // An event with no text slot - a tool-call delta, a ping, a usage report - never grows
    // `text`, so the text window alone says nothing about how much raw stream is still held.
    part.held = typeof part.raw === 'string' ? part.raw.length : part.text.length;
    this.held += part.held;
    this.pending.push(part);
  }

  _shiftPart() {
    const part = this.pending.shift();
    this.held -= part.held;
    return part;
  }

  _clearPending() {
    this.pending.length = 0;
    this.held = 0;
  }

  /** True when the queue holds more than one buffer's worth, however little of it is text. */
  _overHeld() {
    return this.held > this.max || this.pending.length > MAX_PENDING;
  }

  /** Parts whose text is wholly inside the released window, plus a forced release when the buffer is full. */
  _readyParts() {
    const limit = this.offset + this._cut();
    const ready = [];
    while (this.pending.length !== 0 && this.pending[0].end <= limit) ready.push(this._shiftPart());
    while (this.pending.length !== 0 && ((this.offset + this.text.length) - this.pending[0].start > this.max || this._overHeld())) {
      ready.push(this._shiftPart());
    }
    this.done = (this.pending.length !== 0 ? this.pending[0].start : this.offset + this.text.length) - this.offset;
    this._trim();
    return ready;
  }

  /** Rebuild released parts, keeping their exact bytes whenever sanitizing changed nothing. */
  _emitParts(ready) {
    if (ready.length === 0) return [];
    if (this.mode !== 'redact') return ready.map((p) => p.raw);
    let joined = '';
    for (let i = 0; i < ready.length; i++) joined += ready[i].text;
    if (joined.length === 0) return ready.map((p) => p.raw);
    const san = sanitizeOutput(joined, this.opts);
    if (!san.changed) return ready.map((p) => p.raw);
    const per = ready.map((p) => (p.text.length === 0 ? '' : sanitizeOutput(p.text, this.opts).text));
    if (per.join('') === san.text) return ready.map((p, i) => (per[i] === p.text || p.rebuild === null ? p.raw : p.rebuild(per[i])));
    let target = -1;
    for (let i = ready.length - 1; i >= 0; i--) if (ready[i].rebuild !== null) { target = i; break; }
    if (target === -1) return ready.map((p) => p.raw);
    return ready.map((p, i) => {
      if (i === target) return p.rebuild(san.text);
      if (p.rebuild === null || p.text.length === 0) return p.raw;
      return p.rebuild('');
    });
  }

  _splitFrames() {
    for (;;) {
      const a = this.frame.indexOf('\n\n');
      const b = this.frame.indexOf('\r\n\r\n');
      let at = -1;
      let len = 2;
      if (a !== -1 && (b === -1 || a < b)) { at = a; len = 2; } else if (b !== -1) { at = b; len = 4; }
      if (at === -1) break;
      const raw = this.frame.slice(0, at + len);
      this._addPart(parseEvent(raw, this.frame.slice(0, at)));
      this.frame = this.frame.slice(at + len);
    }
    if (this.frame.length > this.max) {
      const raw = this.frame;
      this.frame = '';
      this._addPart({ raw, text: raw, rebuild: (t) => t });
    }
  }

  /**
   * Feed one chunk of the stream.
   * @param {string|Buffer|Uint8Array} chunk
   * @returns {{out: string, findings: Array, blocked: boolean}}
   */
  push(chunk) {
    const s = this._decode(chunk);
    if (this.blocked || this.ended) return { out: '', findings: [], blocked: this.blocked };
    if (!this.sse) { this.text += s; return this._pushText(); }
    this.frame += s;
    this._splitFrames();
    // Textless events would otherwise never reach the rescan threshold, and the release only
    // happens on the scanned path: scan now, so that what is held can still be let go.
    const fresh = this._detect(this._overHeld());
    if (fresh === null) return { out: '', findings: [], blocked: false };
    if (this.blocked) { this._clearPending(); this.text = ''; this.done = 0; this.scanned = 0; return { out: '', findings: fresh, blocked: true }; }
    return { out: this._emitParts(this._readyParts()).join(''), findings: fresh, blocked: false };
  }

  /**
   * Feed one already-decoded SDK delta object.
   * @returns {{out: object[], findings: Array, blocked: boolean}}
   */
  pushObject(obj) {
    this.objects = true;
    if (this.blocked || this.ended) return { out: [], findings: [], blocked: this.blocked };
    const slots = deltaSlots(obj);
    let text = '';
    for (let i = 0; i < slots.length; i++) text += slots[i].text;
    this._addPart({ raw: obj, text, rebuild: slots.length === 0 ? null : (t) => { applySlots(slots, t); return obj; } });
    const fresh = this._detect(this._overHeld());
    if (fresh === null) return { out: [], findings: [], blocked: false };
    if (this.blocked) { this._clearPending(); this.text = ''; this.done = 0; this.scanned = 0; return { out: [], findings: fresh, blocked: true }; }
    return { out: this._emitParts(this._readyParts()), findings: fresh, blocked: false };
  }

  /**
   * Flush everything still held back.
   * @returns {{out: string|object[], findings: Array, blocked: boolean}}
   */
  end() {
    const empty = this.objects ? [] : '';
    if (this.ended) return { out: empty, findings: [], blocked: this.blocked };
    const tail = this.decoder !== null ? this.decoder.end() : '';
    if (this.blocked) { this.ended = true; this.text = ''; this._clearPending(); this.frame = ''; return { out: empty, findings: [], blocked: true }; }
    if (this.sse) {
      this.frame += tail;
      this._splitFrames();
      if (this.frame.length !== 0) { this._addPart(parseEvent(this.frame, this.frame)); this.frame = ''; }
      this.ended = true;
      const fresh = this._detect();
      if (this.blocked) { this._clearPending(); this.text = ''; return { out: '', findings: fresh, blocked: true }; }
      const ready = this.pending.splice(0);
      this.held = 0;
      this.done = this.text.length;
      return { out: this._emitParts(ready).join(''), findings: fresh, blocked: false };
    }
    if (this.objects) {
      this.ended = true;
      const fresh = this._detect();
      if (this.blocked) { this._clearPending(); this.text = ''; return { out: [], findings: fresh, blocked: true }; }
      const ready = this.pending.splice(0);
      this.held = 0;
      this.done = this.text.length;
      return { out: this._emitParts(ready), findings: fresh, blocked: false };
    }
    this.text += tail;
    this.ended = true;
    const fresh = this._detect();
    if (this.blocked) { this.text = ''; return { out: '', findings: fresh, blocked: true }; }
    const out = this.text.slice(this.done);
    this.done = this.text.length;
    return { out: out.length !== 0 && this.mode === 'redact' ? sanitizeOutput(out, this.opts).text : out, findings: fresh, blocked: false };
  }
}

/**
 * The same guard as a Transform, for `pipeline(modelResponse, guardStream(), res)`.
 * Emits a 'finding' event per finding and 'blocked' when it stops the stream.
 * @returns {Transform}
 */
function guardStream(opts) {
  const guard = new StreamGuard(opts);
  let closed = false;
  const stream = new Transform({
    transform(chunk, enc, cb) {
      let r;
      try { r = guard.push(chunk); } catch (err) { cb(err); return; }
      for (let i = 0; i < r.findings.length; i++) stream.emit('finding', r.findings[i]);
      if (!closed && r.out.length !== 0) this.push(r.out);
      if (r.blocked && !closed) { closed = true; stream.emit('blocked', r.findings[0]); this.push(null); }
      cb();
    },
    flush(cb) {
      let r;
      try { r = guard.end(); } catch (err) { cb(err); return; }
      for (let i = 0; i < r.findings.length; i++) stream.emit('finding', r.findings[i]);
      if (!closed && r.out.length !== 0) this.push(r.out);
      if (r.blocked && !closed) { closed = true; stream.emit('blocked', r.findings[0]); }
      cb();
    }
  });
  stream.guard = guard;
  return stream;
}

/**
 * Wrap an SDK stream: strings and buffers are guarded as text, delta objects
 * are guarded by their text and re-emitted (mutated in place when redacting).
 * @returns {AsyncGenerator}
 */
async function* guardAsyncIterable(iterable, opts) {
  const guard = new StreamGuard(opts);
  for await (const chunk of iterable) {
    const text = typeof chunk === 'string' || Buffer.isBuffer(chunk) || ArrayBuffer.isView(chunk);
    const r = text ? guard.push(chunk) : guard.pushObject(chunk);
    if (Array.isArray(r.out)) { for (let i = 0; i < r.out.length; i++) yield r.out[i]; } else if (r.out.length !== 0) yield r.out;
    if (r.blocked) return;
  }
  const r = guard.end();
  if (Array.isArray(r.out)) { for (let i = 0; i < r.out.length; i++) yield r.out[i]; } else if (r.out.length !== 0) yield r.out;
}

/**
 * Wrap a fetch Response, for SDKs that stream over the web streams API.
 * SSE framing is detected from the content type unless `sse` says otherwise.
 * @returns {Response}
 */
function guardResponse(response, opts) {
  const o = Object.assign({}, opts || {});
  if (response === null || typeof response !== 'object' || response.body === null || response.body === undefined) return response;
  if (o.sse === undefined) {
    const ct = response.headers !== undefined && response.headers !== null && typeof response.headers.get === 'function' ? response.headers.get('content-type') : null;
    o.sse = typeof ct === 'string' && /text\/event-stream/i.test(ct);
  }
  const guard = new StreamGuard(o);
  const enc = new TextEncoder();
  const ts = new TransformStream({
    transform(chunk, controller) {
      const r = guard.push(chunk);
      if (r.out.length !== 0) controller.enqueue(enc.encode(r.out));
      if (r.blocked) controller.terminate();
    },
    flush(controller) {
      const r = guard.end();
      if (r.out.length !== 0) controller.enqueue(enc.encode(r.out));
    }
  });
  const headers = new Headers(response.headers);
  headers.delete('content-length');
  const out = new Response(response.body.pipeThrough(ts), { status: response.status, statusText: response.statusText, headers });
  Object.defineProperty(out, 'ironwall', { value: guard, enumerable: false });
  return out;
}

module.exports = { StreamGuard, guardStream, guardAsyncIterable, guardResponse };
