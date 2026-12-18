'use strict';

/**
 * Sentences and the windows over them.
 *
 * An instruction is a statement: its pieces sit in one sentence, or in two that follow each
 * other. Judging a text sentence by sentence is what keeps two unrelated remarks on
 * different pages of a harmless document from adding up to an attack, and what lets one
 * hostile sentence in the middle of that document be seen for what it is.
 */

// A sentence longer than this is cut at the next white space; one with no white space at
// all (a blob, a paragraph of a script that does not use any) is cut at twice the length.
const MAX_SEGMENT = 320;
// A run of short sentences is also judged together up to this many characters.
const SPAN = 240;
const MAX_SEGMENTS = 4000;

/**
 * Split a text into sentence-like segments.
 * @returns {number[]} start offsets, ascending; the last entry is text.length
 */
function segmentsOf(text, maxSegments) {
  const cap = maxSegments || MAX_SEGMENTS;
  const starts = [0];
  const n = text.length;
  let last = 0;
  for (let i = 0; i < n; i++) {
    const c = text.charCodeAt(i);
    let cut = -1;
    if (c === 10) cut = i + 1;
    else if (c === 46 || c === 33 || c === 63) {
      if (i + 1 < n) {
        const d = text.charCodeAt(i + 1);
        if (d === 32 || d === 9 || d === 34 || d === 39 || d === 13) cut = i + 1;
      }
    } else if (c === 0x3002 || c === 0xff01 || c === 0xff1f || c === 0x0964 || c === 0x06d4) cut = i + 1;
    if (cut !== -1) {
      if (cut - last < 12 || cut >= n) continue;
    } else if (i - last >= MAX_SEGMENT && (c === 32 || c === 9 || i - last >= MAX_SEGMENT * 2)) {
      cut = i + 1;
      if (cut >= n) continue;
    } else continue;
    starts.push(cut);
    last = cut;
    if (starts.length >= cap) break;
  }
  starts.push(n);
  return starts;
}

/** The segment an offset falls in. */
function segmentAt(starts, index) {
  let lo = 0;
  let hi = starts.length - 2;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= index) lo = mid; else hi = mid - 1;
  }
  return lo;
}

/**
 * Call fn(from, to) for every window worth judging as one statement: each segment, each pair
 * of neighbours, and a run of short segments up to SPAN characters.
 */
function eachWindow(starts, fn) {
  const n = starts.length - 1;
  for (let i = 0; i < n; i++) {
    fn(i, i);
    if (i + 1 >= n) continue;
    fn(i, i + 1);
    let j = i + 2;
    while (j < n && starts[j + 1] - starts[i] <= SPAN) j++;
    if (j > i + 2) fn(i, j - 1);
  }
}

/** The union of the sets of segments from..to. A single segment is returned as it is. */
function unionOf(sets, from, to) {
  if (from === to) return sets[from];
  const out = new Set(sets[from]);
  for (let k = from + 1; k <= to; k++) for (const v of sets[k]) out.add(v);
  return out;
}

/**
 * Which patterns occur in which segment. Every pattern runs over the whole text once and
 * skips to the next segment after a match, so the work is linear in the text.
 * @param {string} text
 * @param {number[]} starts
 * @param {RegExp[]} globals   patterns with the g flag
 * @param {Array<Set<number>>} sets  one per segment; pattern number + offset is added
 * @param {number} offset
 */
function matchBySegment(text, starts, globals, sets, offset) {
  const single = sets.length === 1;
  for (let c = 0; c < globals.length; c++) {
    const g = globals[c];
    g.lastIndex = 0;
    if (single) {
      if (g.test(text)) sets[0].add(c + offset);
      continue;
    }
    let m;
    while ((m = g.exec(text)) !== null) {
      let seg = segmentAt(starts, m.index);
      // A pattern that opens on the full stop before a sentence starts in the sentence
      // before; what it found belongs to the one it runs into.
      if (seg + 1 < sets.length && starts[seg + 1] - m.index <= 4 && m.index + m[0].length > starts[seg + 1]) seg++;
      sets[seg].add(c + offset);
      const next = starts[seg + 1];
      if (next >= text.length) break;
      // One character short of the next sentence, so that its opening punctuation can match.
      if (next - 1 > g.lastIndex) g.lastIndex = next - 1;
      else if (m[0].length === 0) g.lastIndex++;
    }
  }
}

function globalOf(re) {
  return new RegExp(re.source, re.flags.indexOf('g') === -1 ? re.flags + 'g' : re.flags);
}

module.exports = { segmentsOf, segmentAt, eachWindow, unionOf, matchBySegment, globalOf, MAX_SEGMENT, SPAN };
