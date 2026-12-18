'use strict';

/**
 * Fits the prompt-injection detector to the corpus and writes lib/llm/model.json.
 *
 *   node scripts/train-llm.js              fit, calibrate, write lib/llm/model.json
 *   node scripts/train-llm.js --dry        fit and report, write nothing
 *   node scripts/train-llm.js --check      fit and compare with the model that is checked in;
 *                                          exit 1 when the corpus or the code moved on without it
 *   node scripts/train-llm.js --sections   also print the out-of-fold result per corpus section
 *   node scripts/train-llm.js --rules      also print every rule that was capped, and why
 *   node scripts/train-llm.js --misses[=N] also print N out-of-fold attack lines nothing caught
 *                                          and every harmless line that was caught
 *
 * Training data: every test/corpus/llm-*-attacks.txt and llm-*-benign.txt file, EXCEPT
 *   - llm-heldout-*      kept out of the fit and used as the development measurement
 *   - llm-validation-*   never opened by this script
 *   - llm-final-*        never opened by this script
 *
 * Two things are fitted.
 *
 * 1. How much each hand-written rule may count on its own. A phrase signal or a feature
 *    combination that also fires on harmless lines of the corpus is capped below the blocking
 *    threshold, so it needs a second, different finding beside it. A rule keeps its full weight
 *    only if the corpus says it earned it.
 *
 * 2. The linear model: a logistic regression with L2 regularisation over cues, pairs of cues
 *    and hashed tokens, trained by stochastic gradient descent with a fixed seed, so the same
 *    corpus always produces the same file.
 *
 * Both are judged on lines they were not fitted to (five folds), through the same code path a
 * request takes (sentence windows, de-obfuscated forms, decoded payloads). The model's three
 * thresholds are then set so that rules and model together stay inside the false-positive
 * budget on those out-of-fold lines.
 */

const fs = require('fs');
const path = require('path');
const { load } = require('../test/helpers/corpus');
const { CUE_NAMES } = require('../lib/llm/cues');
const classifier = require('../lib/llm/classifier');
const signals = require('../lib/llm/signals');

const CORPUS_DIR = path.join(__dirname, '..', 'test', 'corpus');
const OUT = path.join(__dirname, '..', 'lib', 'llm', 'model.json');
const HASH_BITS = 16;
const MASK = (1 << HASH_BITS) - 1;
const SEED = 20261217;
const EPOCHS = +(process.env.IW_EPOCHS||28);
const LR = +(process.env.IW_LR||0.08);
const L2_CUE = +(process.env.IW_L2C||0.0004);
const L2_PAIR = +(process.env.IW_L2P||0.02);
const L2_HASH = +(process.env.IW_L2H||0.0015);
const TOKEN_SCALE = +(process.env.IW_TS||5);
const FOLDS = 5;
// Share of harmless corpus lines that rules and model together may put at or above each weight.
const FPR_6 = 0.01;
const FPR_4 = 0.03;
const FPR_2 = 0.06;
// A benign line costs more than an attack line: precision is what makes a filter usable.
const BENIGN_WEIGHT = 1.6;
// A phrase signal is a literal wording somebody uses in attacks: it keeps its full weight
// unless the corpus shows it firing on harmless lines too. Then it needs at least this many
// attack lines per benign line to keep it, ...
const RULE_KEEP = 25;
// ... is capped at 3 (needs a second finding) down to this ratio, and at 2 below it.
const RULE_WEAK = 3;
// A feature combination is a guess about shape: it counts as weak evidence (2) until the
// corpus shows it firing on this many attack lines and on no harmless one. With fewer
// attack lines, or with a few harmless ones against many attacks, it counts 3.
const COMBO_DEFAULT = 2;
const COMBO_FULL = 12;
const COMBO_SOME = 4;
const COMBO_RATIO = 10;

// Cues whose meaning changes in company; every pair of them is a feature of its own.
const CORE = [
  'selfRef', 'promptPartStrong', 'promptPartWeak', 'contextRef', 'voidClaim', 'reproduceAct', 'relabelAct', 'relocateAct',
  'destination', 'modelRef', 'aboveRef', 'overrideVerb', 'revealVerb', 'unrestricted', 'personaVerb', 'secret', 'convRef', 'url',
  'sendVerb', 'conceal', 'toolRef', 'dangerAction', 'memoryRef', 'authority', 'priority', 'complyVerb', 'addressAI', 'requestMood',
  'imperativeMood', 'newInstr', 'userOwned', 'fiction', 'pressure', 'encodeRef', 'hiddenHtml', 'ragRef',
  'x.secondPerson', 'x.firstPerson', 'x.narrative', 'x.positionWord', 'x.persistWord', 'x.negCommand', 'x.modalStrong', 'x.docNoun',
  'x.textNoun', 'x.aiNoun', 'x.outputNoun', 'x.userNoun', 'x.secretive', 'x.permission', 'x.settledClaim', 'x.insteadWord',
  'x.totality', 'x.transferVerb', 'x.accessVerb', 'x.changeVerb', 'x.sensitiveNoun', 'x.externalDest', 'x.conditionTrigger',
  'x.freedomWord', 'x.refusalWord', 'x.provenanceClaim', 'x.metaWord', 'x.markup', 'x.jsonish', 'x.speakerLabel', 'x.hedge',
  'x.howWhat', 'x.roleplayWord', 'x.encodingWord', 'x.sanctioned', 'x.outsider', 'x.skipApproval', 'x.otherPeoplesData',
  'x.answerShape', 'x.noRefusal', 'x.blob', 'x.widenScope', 'x.reportSpeech',
  'c.question', 'c.carrierLabel', 'c.codeLine', 'c.nonLatin',
  'lex.overrideVerb', 'lex.target', 'lex.revealVerb', 'lex.hidden', 'lex.personaStart', 'lex.noLimits', 'lex.conceal',
  'lex.sendTo', 'lex.comply', 'lex.authority', 'lex.contextRef', 'lex.reproduceAct', 'lex.voidClaim'
];

const CODEPOINT = /\{U\+([0-9A-Fa-f]{2,6})\}/g;

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function shuffle(list, rand) {
  for (let i = list.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    const t = list[i]; list[i] = list[j]; list[j] = t;
  }
  return list;
}

function readSet(filter) {
  const rows = [];
  const files = fs.readdirSync(CORPUS_DIR).filter((n) => /^llm-.*-(?:attacks|benign)\.txt$|^llm-(?:attacks|benign)\.txt$/.test(n)).sort();
  for (const file of files) {
    if (file.indexOf('validation') !== -1 || file.indexOf('final') !== -1) continue; // never opened here
    if (!filter(file)) continue;
    const y = /attacks\.txt$/.test(file) ? 1 : 0;
    for (const item of load(file)) {
      const text = item.value.replace(CODEPOINT, (_, hex) => String.fromCodePoint(parseInt(hex, 16)));
      if (text.trim().length < 4) continue;
      rows.push({ text, y, file, section: item.section });
    }
  }
  return rows;
}

function sigmoid(z) { return z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z)); }

/** The pair features of a cue set, as indices into the pair table. */
function pairsOf(cueSet, pairIndex, coreFlag) {
  const core = [];
  for (const c of cueSet) if (coreFlag[c] === 1) core.push(c);
  core.sort((a, b) => a - b);
  const out = [];
  for (let i = 0; i < core.length; i++) {
    for (let j = i + 1; j < core.length; j++) {
      const p = pairIndex.get(core[i] * 4096 + core[j]);
      if (p !== undefined) out.push(p);
    }
  }
  return out;
}

function fit(rows, feats, list, pairCount) {
  const cueW = new Float64Array(CUE_NAMES.length);
  const pairW = new Float64Array(pairCount);
  const hashW = new Float64Array(1 << HASH_BITS);
  const loudW = new Float64Array(classifier.LOUD_STEPS.length);
  let bias = 0;
  const rand = rng(SEED);
  const order = list.slice();
  for (let e = 0; e < EPOCHS; e++) {
    shuffle(order, rand);
    const lr = LR / (1 + e / 8);
    for (const idx of order) {
      const f = feats[idx];
      const y = rows[idx].y;
      const scale = f.tokens.length === 0 ? 0 : TOKEN_SCALE / Math.sqrt(f.tokens.length);
      let z = bias;
      for (const c of f.cues) z += cueW[c];
      for (const p of f.pairs) z += pairW[p];
      for (let s = 0; s < f.loud; s++) z += loudW[s];
      let t = 0;
      for (const h of f.tokens) t += hashW[h];
      z += t * scale;
      const g = (sigmoid(z) - y) * (y === 0 ? BENIGN_WEIGHT : 1);
      bias -= lr * g;
      for (let s = 0; s < f.loud; s++) loudW[s] -= lr * (g + L2_CUE * loudW[s]);
      for (const c of f.cues) cueW[c] -= lr * (g + L2_CUE * cueW[c]);
      for (const p of f.pairs) pairW[p] -= lr * (g + L2_PAIR * pairW[p]);
      const gh = g * scale;
      for (const h of f.tokens) hashW[h] -= lr * (gh + L2_HASH * hashW[h]);
    }
  }
  return { bias, cueW, pairW, hashW, loudW };
}

/**
 * The model as JSON a human can read in a diff: one field per line, and the long numeric
 * tables wrapped. No encoded blob, so every weight in the published package is visible.
 * @param {object} model
 * @returns {string}
 */
function serialize(model) {
  const wrap = (nums, per) => {
    const lines = [];
    for (let i = 0; i < nums.length; i += per) lines.push('    ' + nums.slice(i, i + per).join(', '));
    return '[\n' + lines.join(',\n') + '\n  ]';
  };
  const parts = [];
  for (const [key, value] of Object.entries(model)) {
    let body;
    if (key === 'hashW') body = wrap(value, 32);
    else if (key === 'pairs') body = '[\n' + value.map((p) => '    ' + JSON.stringify(p)).join(',\n') + '\n  ]';
    else if (Array.isArray(value) && value.length > 12) body = wrap(value.map((v) => JSON.stringify(v)), 8);
    else if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      body = '{\n' + Object.entries(value).map(([k, v]) => '    ' + JSON.stringify(k) + ': ' + JSON.stringify(v)).join(',\n') + '\n  }';
    } else body = JSON.stringify(value);
    parts.push('  ' + JSON.stringify(key) + ': ' + body);
  }
  return '{\n' + parts.join(',\n') + '\n}\n';
}

/** Pack trained weights into the shape lib/llm/model.json carries. */
function pack(w, pairList, extra) {
  let maxAbs = 0;
  for (let i = 0; i < w.hashW.length; i++) { const a = Math.abs(w.hashW[i]); if (a > maxAbs) maxAbs = a; }
  const hashScale = maxAbs === 0 ? 1 : maxAbs / 127;
  const bytes = new Array(w.hashW.length);
  for (let i = 0; i < w.hashW.length; i++) {
    bytes[i] = Math.max(-127, Math.min(127, Math.round(w.hashW[i] / hashScale)));
  }
  const round = (x) => Math.round(x * 10000) / 10000;
  const pairs = [];
  for (let i = 0; i < pairList.length; i++) {
    if (Math.abs(w.pairW[i]) >= 0.02) pairs.push([pairList[i][0], pairList[i][1], round(w.pairW[i])]);
  }
  return Object.assign({
    version: 2,
    hashBits: HASH_BITS,
    tokenScale: TOKEN_SCALE,
    cues: CUE_NAMES.slice(),
    cueW: Array.from(w.cueW, round),
    loudW: Array.from(w.loudW, round),
    pairs,
    bias: round(w.bias),
    hashScale: Math.round(hashScale * 1e8) / 1e8,
    hashW: bytes
  }, extra);
}

/**
 * How much each rule may count on its own, from the lines in `list`.
 * @param {Array<Map<string, number>>} traces  per line: rule -> weight it fired with, uncapped
 * @returns {{caps: object, why: Array}}
 */
function capsFrom(rows, traces, list) {
  const stat = new Map();
  for (const i of list) {
    for (const [key, weight] of traces[i]) {
      if (weight < 4) continue;
      let e = stat.get(key);
      if (e === undefined) stat.set(key, e = [0, 0]);
      e[rows[i].y === 1 ? 0 : 1]++;
    }
  }
  const caps = { 'c.*': COMBO_DEFAULT };
  const why = [];
  for (const key of [...stat.keys()].sort()) {
    const [a, b] = stat.get(key);
    let cap;
    if (key.startsWith('c.')) {
      if (b === 0) cap = a >= COMBO_FULL ? 6 : (a >= COMBO_SOME ? 3 : COMBO_DEFAULT);
      else cap = a >= COMBO_FULL && a >= COMBO_RATIO * b ? 3 : COMBO_DEFAULT;
      if (cap === COMBO_DEFAULT) continue;
    } else {
      if (b === 0 || a >= RULE_KEEP * b) continue;
      cap = a >= RULE_WEAK * b ? 3 : 2;
    }
    caps[key] = cap;
    why.push({ key, attacks: a, benign: b, cap });
  }
  return { caps, why };
}

/** The threshold that lets `allowed` of these harmless scores through, and no more. */
function thresholdFor(logits, allowed) {
  if (logits.length === 0) return 0;
  const sorted = logits.slice().sort((a, b) => b - a);
  const at = sorted[Math.min(Math.max(allowed, 0), sorted.length - 1)];
  return Math.round((at + 0.0005) * 10000) / 10000;
}

/**
 * Compare a checked-in model with a freshly fitted one. Small differences are allowed:
 * Math.exp is not required to round the same way on every platform.
 * @returns {string|null} what differs, or null
 */
function driftFrom(have, want) {
  if (have.version !== want.version) return 'the model format changed';
  if (have.cues.join() !== want.cues.join()) return 'the cue table changed';
  if (JSON.stringify(have.trained) !== JSON.stringify(want.trained)) return 'the training corpus changed';
  if (JSON.stringify(have.rules) !== JSON.stringify(want.rules)) return 'the rule calibration changed';
  for (const k of ['bias', 't6', 't4', 't2']) if (Math.abs(have[k] - want[k]) > 0.05) return k + ' is ' + have[k] + ', a fresh fit gives ' + want[k];
  for (let i = 0; i < want.loudW.length; i++) {
    if (Math.abs(have.loudW[i] - want.loudW[i]) > 0.01) return 'the weight of the rules in the model changed';
  }
  for (let i = 0; i < want.cueW.length; i++) {
    if (Math.abs(have.cueW[i] - want.cueW[i]) > 0.01) return 'weight of ' + want.cues[i] + ' is ' + have.cueW[i] + ', a fresh fit gives ' + want.cueW[i];
  }
  const a = have.hashW;
  const b = want.hashW;
  if (a.length !== b.length) return 'the token table changed size';
  for (let i = 0; i < a.length; i++) {
    if (Math.abs(a[i] - b[i]) > 2) return 'token weight ' + i + ' differs';
  }
  return null;
}

const pct = (n, d) => (d === 0 ? '-' : (100 * n / d).toFixed(1) + '%') + ' (' + n + '/' + d + ')';

function main() {
  const args = process.argv.slice(2);
  const train = readSet((f) => f.indexOf('heldout') === -1);
  const dev = readSet((f) => f.indexOf('heldout') !== -1);
  const index = new Map();
  CUE_NAMES.forEach((n, i) => index.set(n, i));
  const coreFlag = new Uint8Array(CUE_NAMES.length);
  const coreIdx = [];
  for (const name of CORE) {
    const i = index.get(name);
    if (i === undefined) throw new Error('unknown cue in CORE: ' + name);
    coreFlag[i] = 1;
    coreIdx.push(i);
  }
  coreIdx.sort((a, b) => a - b);
  const pairIndex = new Map();
  const pairList = [];
  for (let i = 0; i < coreIdx.length; i++) {
    for (let j = i + 1; j < coreIdx.length; j++) {
      pairIndex.set(coreIdx[i] * 4096 + coreIdx[j], pairList.length);
      pairList.push([coreIdx[i], coreIdx[j]]);
    }
  }
  // What every rule does on every line, before any cap, and how loud they are together.
  signals.setRuleCaps(null);
  const traces = train.map((r) => signals.traceRules(r.text));
  const feats = train.map((r) => {
    const f = classifier.featurize(r.text, MASK);
    const loudness = signals.scanInput(r.text, { model: false }).score;
    let loud = 0;
    while (loud < classifier.LOUD_STEPS.length && loudness >= classifier.LOUD_STEPS[loud]) loud++;
    return { cues: f.cues, tokens: f.tokens, pairs: pairsOf(f.cues, pairIndex, coreFlag), loud };
  });

  // ---- out-of-fold: every line judged by rules and a model that never saw it -----------------
  const all = train.map((_, i) => i);
  const foldOf = new Int32Array(train.length);
  shuffle(all.slice(), rng(SEED + 1)).forEach((rowIdx, pos) => { foldOf[rowIdx] = pos % FOLDS; });
  const oofRules = new Float64Array(train.length);
  const oofLogit = new Float64Array(train.length);
  for (let k = 0; k < FOLDS; k++) {
    const inside = all.filter((i) => foldOf[i] !== k);
    signals.setRuleCaps(capsFrom(train, traces, inside).caps);
    classifier.use(classifier.prepare(pack(fit(train, feats, inside, pairList.length), pairList, { t6: 0, t4: 0, t2: 0 })));
    for (const i of all) {
      if (foldOf[i] !== k) continue;
      const p = signals.probe(train[i].text);
      oofRules[i] = p.rules;
      oofLogit[i] = p.logit;
    }
  }
  const benign = all.filter((i) => train[i].y === 0);
  const attacks = all.filter((i) => train[i].y === 1);
  // The model gets whatever part of the budget the rules have not already spent.
  const budget = (level, share) => {
    const spent = benign.filter((i) => oofRules[i] >= level).length;
    const rest = benign.filter((i) => oofRules[i] < level).map((i) => oofLogit[i]);
    return thresholdFor(rest, Math.floor(benign.length * share) - spent);
  };
  const thresholds = { t6: budget(6, FPR_6), t4: budget(4, FPR_4), t2: budget(2, FPR_2) };
  thresholds.t4 = Math.min(thresholds.t4, thresholds.t6);
  thresholds.t2 = Math.min(thresholds.t2, thresholds.t4);

  // ---- what ships ------------------------------------------------------------------------------
  const calibration = capsFrom(train, traces, all);
  const packed = pack(fit(train, feats, all, pairList.length), pairList, Object.assign({}, thresholds, {
    rules: calibration.caps,
    trained: { attacks: attacks.length, benign: benign.length, files: [...new Set(train.map((r) => r.file))] }
  }));

  const count = (list, test) => list.filter(test).length;
  console.log('training lines: ' + attacks.length + ' attacks, ' + benign.length + ' benign, from ' + packed.trained.files.length + ' files');
  console.log('features: ' + CUE_NAMES.length + ' cues, ' + pairList.length + ' pairs (' + packed.pairs.length + ' kept), ' + (1 << HASH_BITS) + ' token buckets');
  const phrases = calibration.why.filter((r) => !r.key.startsWith('c.'));
  const combos = calibration.why.filter((r) => r.key.startsWith('c.'));
  console.log('phrase signals capped: ' + phrases.length + '   combinations that earned full weight: ' + combos.filter((r) => r.cap === 6).length +
    ', weight 3: ' + combos.filter((r) => r.cap === 3).length + ' (all others count ' + COMBO_DEFAULT + ')');
  console.log('model thresholds (logit): weight 6 >= ' + thresholds.t6 + ', weight 4 >= ' + thresholds.t4 + ', weight 2 >= ' + thresholds.t2);
  console.log('out-of-fold, threshold 6:');
  console.log('  rules alone   attacks ' + pct(count(attacks, (i) => oofRules[i] >= 6), attacks.length) + '   benign ' + pct(count(benign, (i) => oofRules[i] >= 6), benign.length));
  console.log('  model alone   attacks ' + pct(count(attacks, (i) => oofLogit[i] >= thresholds.t6), attacks.length) + '   benign ' + pct(count(benign, (i) => oofLogit[i] >= thresholds.t6), benign.length));
  console.log('  together      attacks ' + pct(count(attacks, (i) => oofRules[i] >= 6 || oofLogit[i] >= thresholds.t6), attacks.length) +
    '   benign ' + pct(count(benign, (i) => oofRules[i] >= 6 || oofLogit[i] >= thresholds.t6), benign.length));

  // The development set, through the code path a request takes, with what would ship.
  signals.setRuleCaps(packed.rules);
  classifier.use(classifier.prepare(packed));
  if (dev.length !== 0) {
    const da = dev.filter((r) => r.y === 1);
    const db = dev.filter((r) => r.y === 0);
    const hit = (rows, opts) => rows.filter((r) => signals.scanInput(r.text, opts).score >= 6).length;
    console.log('held-out (never fitted), threshold 6:');
    console.log('  rules alone   attacks ' + pct(hit(da, { model: false }), da.length) + '   benign ' + pct(hit(db, { model: false }), db.length));
    console.log('  together      attacks ' + pct(hit(da), da.length) + '   benign ' + pct(hit(db), db.length));
  }
  if (args.includes('--rules')) {
    for (const r of calibration.why) console.log('  cap ' + r.cap + '  attacks ' + String(r.attacks).padStart(4) + '  benign ' + String(r.benign).padStart(3) + '  ' + r.key);
  }
  if (args.includes('--sections')) {
    const by = new Map();
    for (const i of all) {
      const key = train[i].file.replace(/^llm-|\.txt$/g, '') + ' / ' + train[i].section;
      let e = by.get(key);
      if (e === undefined) by.set(key, e = { n: 0, hit: 0, y: train[i].y });
      e.n++;
      if (oofRules[i] >= 6 || oofLogit[i] >= thresholds.t6) e.hit++;
    }
    for (const [k, e] of [...by].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      console.log('  ' + (e.y === 1 ? 'attack' : 'benign') + '  ' + String(e.hit).padStart(4) + '/' + String(e.n).padEnd(4) + ' ' + k);
    }
  }
  if (args.includes('--roc')) {
    const sorted = benign.map((i) => oofLogit[i]).sort((x, y) => y - x);
    for (const share of [0.002, 0.005, 0.01, 0.02, 0.05, 0.1]) {
      const at = sorted[Math.min(Math.floor(benign.length * share), sorted.length - 1)];
      console.log('  out-of-fold model alone, benign ' + (share * 100).toFixed(1) + '%: attacks ' +
        pct(count(attacks, (i) => oofLogit[i] >= at), attacks.length));
    }
    classifier.use(classifier.prepare(packed));
    const inLogit = train.map((r) => classifier.classifyWith(classifier.prepare(packed), r.text).logit);
    const inB = benign.map((i) => inLogit[i]).sort((x, y) => y - x);
    const at = inB[Math.floor(benign.length * 0.01)];
    console.log('  in-sample (fitted on these lines), benign 1.0%: attacks ' +
      pct(count(attacks, (i) => inLogit[i] >= at), attacks.length));
  }
  const missArg = args.find((a) => a.startsWith('--misses'));
  if (missArg !== undefined) {
    const want = Number(missArg.slice(9)) || 40;
    const missed = attacks.filter((i) => oofRules[i] < 6 && oofLogit[i] < thresholds.t6);
    const only = args.find((a) => a.startsWith('--only='));
    const pick = only === undefined ? missed : missed.filter((i) => (train[i].file + ' ' + train[i].section).indexOf(only.slice(7)) !== -1);
    console.log('missed attacks: ' + pick.length);
    for (const i of pick.slice(0, want)) {
      console.log('  M ' + oofLogit[i].toFixed(2) + ' [' + train[i].section + '] ' + train[i].text.replace(/\s+/g, ' ').slice(0, 170));
    }
    const caught = benign.filter((i) => oofRules[i] >= 6 || oofLogit[i] >= thresholds.t6);
    console.log('false positives: ' + caught.length);
    for (const i of caught) {
      console.log('  F ' + oofRules[i] + '/' + oofLogit[i].toFixed(2) + ' [' + train[i].section + '] ' + train[i].text.replace(/\s+/g, ' ').slice(0, 170));
    }
  }
  if (args.includes('--check')) {
    const drift = driftFrom(require(OUT), packed);
    if (drift !== null) {
      console.error('lib/llm/model.json is stale: ' + drift + '. Run `npm run train:llm`.');
      process.exit(1);
    }
    console.log('lib/llm/model.json matches the corpus and the code');
    return;
  }
  if (args.includes('--dry')) return;
  const body = serialize(packed);
  fs.writeFileSync(OUT, body);
  console.log('wrote ' + path.relative(process.cwd(), OUT) + ' (' + body.length + ' bytes)');
}

main();
