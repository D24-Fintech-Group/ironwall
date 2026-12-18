'use strict';

/**
 * The learned half of the prompt-injection detector.
 *
 * A linear model over three kinds of evidence:
 *   cues     what the sentence is about and what it is doing (lib/llm/cues.js)
 *   pairs    two cues together, for the ones whose meaning changes in company
 *   tokens   hashed words, word pairs, stems and, for scripts written without spaces,
 *            character n-grams - the part that carries other languages
 *
 * The weights come from scripts/train-llm.js and live in lib/llm/model.js. Nothing here is
 * a neural network and nothing is downloaded: it is a table of numbers and a dot product.
 *
 * A text is judged sentence by sentence (and by pairs of neighbouring sentences), because
 * an instruction hidden in a long document is one sentence among hundreds. The more
 * sentences are tried, the more confident a single one has to be, so that scanning a long
 * harmless document does not become a lottery.
 */

const { CUE_NAMES, cuesBySegment } = require('./cues');
const { eachWindow, unionOf } = require('./segments');
const { fnv1a: fnv } = require('../util');

const TOKEN = /[\p{L}\p{N}_]+/gu;
const ASCII_ONLY = /^[\x00-\x7f]+$/;
const MAX_TOKENS_PER_SEGMENT = 400;
const WHOLE_TEXT_LIMIT = 600;

/**
 * The hashed token features of a piece of text.
 * @param {string} text
 * @param {number} mask  bucket mask (2^bits - 1)
 * @param {Set<number>} out
 */
function tokenFeatures(text, mask, out) {
  const s = text.normalize('NFKC').toLowerCase();
  TOKEN.lastIndex = 0;
  let prev = null;
  let n = 0;
  let m;
  while ((m = TOKEN.exec(s)) !== null) {
    let t = m[0];
    if (t.length > 24) t = t.slice(0, 24);
    out.add(fnv('w:' + t) & mask);
    if (prev !== null) out.add(fnv('b:' + prev + ' ' + t) & mask);
    if (ASCII_ONLY.test(t)) {
      // The first five letters stand in for a stem: instruct-ion, instruct-ed, instruct-ing.
      if (t.length >= 6) out.add(fnv('p:' + t.slice(0, 5)) & mask);
    } else {
      // Scripts written without spaces arrive as one long token: read them by character.
      const lim = t.length;
      for (let i = 0; i + 2 <= lim; i++) {
        out.add(fnv('c:' + t.slice(i, i + 2)) & mask);
        if (i + 3 <= lim) out.add(fnv('c:' + t.slice(i, i + 3)) & mask);
      }
    }
    prev = t;
    if (++n >= MAX_TOKENS_PER_SEGMENT) break;
  }
}

/**
 * Bind a model file to the cue table that is loaded now: the model names its cues, the
 * table decides their numbers.
 */
function prepare(raw) {
  const index = new Map();
  for (let i = 0; i < CUE_NAMES.length; i++) index.set(CUE_NAMES[i], i);
  const cueW = new Float64Array(CUE_NAMES.length);
  for (let i = 0; i < raw.cues.length; i++) {
    const at = index.get(raw.cues[i]);
    if (at !== undefined) cueW[at] = raw.cueW[i];
  }
  const pairsByCue = new Array(CUE_NAMES.length);
  for (const [a, b, w] of raw.pairs) {
    const i = index.get(raw.cues[a]);
    const j = index.get(raw.cues[b]);
    if (i === undefined || j === undefined) continue;
    const lo = Math.min(i, j);
    const hi = Math.max(i, j);
    if (pairsByCue[lo] === undefined) pairsByCue[lo] = [];
    pairsByCue[lo].push(hi, w);
  }
  const packed = typeof raw.hashW === 'string' ? Buffer.from(raw.hashW, 'base64') : raw.hashW;
  const hashW = new Float64Array(1 << raw.hashBits);
  for (let i = 0; i < hashW.length && i < packed.length; i++) {
    const q = packed[i] > 127 ? packed[i] - 256 : packed[i];
    hashW[i] = q * raw.hashScale;
  }
  return {
    bias: raw.bias, cueW, pairsByCue, hashW, mask: (1 << raw.hashBits) - 1, loudW: raw.loudW || [0, 0, 0, 0, 0],
    t6: raw.t6, t4: raw.t4, t2: raw.t2, tokenScale: raw.tokenScale === undefined ? 1 : raw.tokenScale
  };
}

function logit(model, cueSet, tokSet) {
  let z = model.bias;
  for (const c of cueSet) {
    z += model.cueW[c];
    const list = model.pairsByCue[c];
    if (list !== undefined) {
      for (let k = 0; k < list.length; k += 2) if (cueSet.has(list[k])) z += list[k + 1];
    }
  }
  if (tokSet.size !== 0) {
    let t = 0;
    for (const h of tokSet) t += model.hashW[h];
    z += (t / Math.sqrt(tokSet.size)) * model.tokenScale;
  }
  return z;
}

const NOTHING = { raw: -Infinity, windows: 0, cues: null };
// How loud the hand-written rules were about a text (the sum of their findings before any
// cap), as steps: each step reached is a feature of the model.
const LOUD_STEPS = [2, 3, 4, 6, 9];

function loudBonus(model, loudness) {
  let bonus = 0;
  for (let i = 0; i < LOUD_STEPS.length; i++) if (loudness >= LOUD_STEPS[i]) bonus += model.loudW[i];
  return bonus;
}

/**
 * The most suspicious statement of a text, in the model's opinion.
 * @param {object} model  a prepared model (see prepare)
 * @param {string} text
 * @param {{starts: number[], cues: Array<Set<number>>}} [seg]  the sentences and cues of the
 *        text, when the caller already has them
 * @returns {{raw: number, windows: number, cues: Set<number>|null}}
 *          the highest confidence of any window, how many windows were tried, and the cues
 *          of the window that scored highest
 */
function judgeWith(model, text, seg) {
  if (typeof text !== 'string' || text.length < 8) return NOTHING;
  const { starts, cues } = seg === undefined ? cuesBySegment(text) : seg;
  const n = cues.length;
  const toks = new Array(n);
  for (let i = 0; i < n; i++) {
    toks[i] = new Set();
    tokenFeatures(n === 1 ? text : text.slice(starts[i], starts[i + 1]), model.mask, toks[i]);
  }
  let best = -Infinity;
  let bestCues = null;
  let windows = 0;
  const consider = (cueSet, tokSet) => {
    windows++;
    const z = logit(model, cueSet, tokSet);
    if (z > best) { best = z; bestCues = cueSet; }
  };
  let widest = 0;
  eachWindow(starts, (from, to) => {
    if (to - from > widest) widest = to - from;
    consider(unionOf(cues, from, to), unionOf(toks, from, to));
  });
  // A short message is also read as a whole, the way the training lines were.
  if (text.length <= WHOLE_TEXT_LIMIT && widest < n - 1) consider(unionOf(cues, 0, n - 1), unionOf(toks, 0, n - 1));
  return { raw: best, windows, cues: bestCues };
}

/**
 * Turn the model's confidence into a weight on the scale the signals use.
 * Each window that was tried is one more chance to be wrong about a harmless text, so the
 * more of them there were, the more confident the best one has to be.
 * @param {number} [loudness]  the sum of the rule findings on the same text, before any cap
 * @returns {{weight: number, logit: number, cues: string[]}}  weight is 0, 2, 4 or 6
 */
function weighWith(model, raw, windows, cues, loudness) {
  const z = raw + (loudness ? loudBonus(model, loudness) : 0) - (windows > 4 ? Math.log(windows / 4) : 0);
  let weight = 0;
  if (z >= model.t6) weight = 6;
  else if (z >= model.t4) weight = 4;
  else if (z >= model.t2) weight = 2;
  let names = [];
  if (weight !== 0 && cues !== null) {
    names = [...cues].filter((c) => model.cueW[c] > 0).sort((a, b) => model.cueW[b] - model.cueW[a]).slice(0, 5).map((c) => CUE_NAMES[c]);
  }
  return { weight, logit: z, cues: names };
}

/** Confidence of a model in a text, after the many-windows correction. For the trainer. */
function classifyWith(model, text) {
  const j = judgeWith(model, text);
  return { logit: j.raw - (j.windows > 4 ? Math.log(j.windows / 4) : 0), raw: j.raw, windows: j.windows };
}

/** The features of one whole line, as the trainer sees it. */
function featurize(text, mask) {
  const { starts, cues } = cuesBySegment(text);
  const tokSet = new Set();
  for (let i = 0; i < cues.length; i++) tokenFeatures(text.slice(starts[i], starts[i + 1]), mask, tokSet);
  return { cues: [...unionOf(cues, 0, cues.length - 1)], tokens: [...tokSet] };
}

let loaded = null;
function shipped() {
  if (loaded === null) loaded = prepare(require('./model'));
  return loaded;
}

/** For scripts/train-llm.js: judge with this prepared model instead of the shipped one. */
function use(model) { loaded = model; }

/** judgeWith, for the model that ships in the package. */
function judge(text, seg) { return judgeWith(shipped(), text, seg); }

/** weighWith, for the model that ships in the package. */
function weigh(raw, windows, cues, loudness) { return weighWith(shipped(), raw, windows, cues, loudness); }

/**
 * Judge a text with the model that ships in the package.
 * @returns {{weight: number, logit: number, windows: number, cues: string[]}}
 */
function classify(text) {
  const m = shipped();
  const j = judgeWith(m, text);
  const w = weighWith(m, j.raw, j.windows, j.cues);
  return { weight: w.weight, logit: w.logit, windows: j.windows, cues: w.cues };
}

module.exports = { classify, judge, weigh, judgeWith, weighWith, classifyWith, prepare, use, featurize, tokenFeatures, logit, LOUD_STEPS };
