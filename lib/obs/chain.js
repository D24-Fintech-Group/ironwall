'use strict';

/**
 * A log that says when it has been edited.
 *
 * Every record is hashed together with the hash of the record before it, so the chain of
 * hashes depends on the whole history. Change one record, remove one, reorder two, and the
 * hash of every record after it no longer matches: `verify()` names the first entry that
 * does not fit. It does not stop somebody who can rewrite the whole file from the tampered
 * point onwards, which is why the head hash is worth shipping somewhere else (an alert
 * sink, another host) and why entries can also be keyed with the deployment secret.
 *
 * The record is serialised with its keys in a fixed order, so that two processes that hold
 * the same record compute the same hash.
 */

const crypto = require('node:crypto');

const GENESIS = '0'.repeat(64);

/** JSON with object keys sorted, so that serialisation does not depend on insertion order. */
function canonical(value, depth) {
  const d = depth === undefined ? 0 : depth;
  if (value === null || typeof value !== 'object' || d > 8) return JSON.stringify(value === undefined ? null : value);
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length && i < 1000; i++) parts.push(canonical(value[i], d + 1));
    return '[' + parts.join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    parts.push(JSON.stringify(k) + ':' + canonical(value[k], d + 1));
  }
  return '{' + parts.join(',') + '}';
}

/**
 * @param {{seq: number, prev: string, record: object}} entry
 * @param {Buffer|string|null} secret when given the chain is keyed, and verification needs the same key
 */
function digest(entry, secret) {
  const material = entry.seq + '|' + entry.prev + '|' + canonical(entry.record);
  const h = secret ? crypto.createHmac('sha256', secret) : crypto.createHash('sha256');
  return h.update(material).digest('hex');
}

class Chain {
  /**
   * @param {{secret?: Buffer|string|null}} [opts]
   */
  constructor(opts) {
    const o = opts || {};
    this.secret = o.secret || null;
    this.seq = 0;
    this.head = GENESIS;
  }

  /**
   * Chain one record.
   * @returns {{seq: number, prev: string, hash: string, record: object}}
   */
  append(record) {
    const entry = { seq: this.seq, prev: this.head, hash: '', record };
    entry.hash = digest(entry, this.secret);
    this.seq++;
    this.head = entry.hash;
    return entry;
  }

  /** One entry as the line that goes into a file. */
  static line(entry) {
    return JSON.stringify({ seq: entry.seq, prev: entry.prev, hash: entry.hash, record: entry.record });
  }
}

/**
 * Check that a sequence of entries is the one that was written.
 * @param {Array<object>} entries in the order they were appended
 * @param {{secret?: Buffer|string|null, from?: string}} [opts] `from` is the head hash the chain continues
 * @returns {{ok: boolean, entries: number, head: string, brokenAt: number, reason: string}}
 */
function verify(entries, opts) {
  const o = opts || {};
  const secret = o.secret || null;
  let prev = typeof o.from === 'string' && o.from !== '' ? o.from : GENESIS;
  let expectedSeq = entries.length !== 0 && Number.isFinite(entries[0].seq) ? entries[0].seq : 0;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const at = i;
    if (e === null || typeof e !== 'object') return fail(at, 'entry ' + at + ' is not an object', prev, entries.length);
    if (!Number.isFinite(e.seq)) return fail(at, 'entry ' + at + ' has no sequence number', prev, entries.length);
    if (e.seq !== expectedSeq) return fail(at, 'entry ' + at + ' has sequence ' + e.seq + ', expected ' + expectedSeq + ': a record was removed or reordered', prev, entries.length);
    if (e.prev !== prev) return fail(at, 'entry ' + at + ' follows ' + String(e.prev).slice(0, 16) + ', but the record before it hashes to ' + prev.slice(0, 16), prev, entries.length);
    const expected = digest({ seq: e.seq, prev: e.prev, record: e.record }, secret);
    if (expected !== e.hash) return fail(at, 'entry ' + at + ' does not match its hash: the record was changed after it was written', prev, entries.length);
    prev = e.hash;
    expectedSeq++;
  }
  return { ok: true, entries: entries.length, head: prev, brokenAt: -1, reason: '' };
}

function fail(at, reason, head, total) {
  return { ok: false, entries: total, head, brokenAt: at, reason };
}

/** Parse a file of one JSON entry per line, ignoring blank lines. */
function parseLines(text) {
  const entries = [];
  const bad = [];
  const lines = String(text).split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line === '') continue;
    try { entries.push(JSON.parse(line)); } catch (_) { bad.push(i + 1); }
  }
  return { entries, bad };
}

module.exports = { Chain, verify, digest, canonical, parseLines, GENESIS };
