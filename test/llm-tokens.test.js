'use strict';

// Token estimation, model prices, per-call cost and spend budgets.

const test = require('node:test');
const assert = require('node:assert/strict');
const { estimateTokens, MODEL_PRICES, PRICES_AS_OF, resolveModel, costOf, CostBudget, guardRequest } = require('../lib/llm/tokens');
const { budget } = require('./helpers/timing');

// Reference counts are hand-counted BPE (cl100k/o200k) tokenisations of each sample.
const FIXTURES = [
  ['Hello, world!', 4],
  ['The quick brown fox jumps over the lazy dog.', 10],
  ['In a distributed system, backpressure is the mechanism by which a consumer signals to a producer that it cannot keep up with the rate of incoming messages.', 37],
  ['function add(a, b) { return a + b; }', 13],
  ['def fib(n):\n    if n < 2:\n        return n\n    return fib(n - 1) + fib(n - 2)\n', 30],
  ['{"name":"ada","roles":["admin","editor"],"active":true,"score":42}', 20],
  ['const rows = await db.query(`SELECT id, email FROM users WHERE tenant_id = $1 LIMIT 50`, [tenantId]);', 29],
  ['\u4f60\u597d\uff0c\u4e16\u754c\uff01\u8fd9\u662f\u4e00\u4e2a\u6d4b\u8bd5\u3002', 13],
  ['Dear Dr. Alvarez,\n\nThank you for the update on 2024-11-20. The invoice total is $1,250.00.\n\nBest regards,\nSam', 36],
  ['## Install\n\nRun `npm install ironwall` and add the middleware before your routes.\n', 20]
];

test('token estimates stay within 15% of a BPE tokenizer', () => {
  assert.ok(FIXTURES.length >= 6);
  for (const [text, reference] of FIXTURES) {
    const got = estimateTokens(text);
    const off = Math.abs(got - reference) / reference;
    assert.ok(off <= 0.15, JSON.stringify(text.slice(0, 40)) + ': estimated ' + got + ', reference ' + reference + ' (' + Math.round(off * 100) + '% off)');
  }
});

test('estimateTokens accepts strings, messages and message lists', () => {
  assert.equal(estimateTokens(''), 0);
  assert.equal(estimateTokens(null), 0);
  assert.equal(estimateTokens(undefined), 0);
  assert.equal(estimateTokens('a'), 1, 'any text costs at least one token');
  assert.ok(Number.isInteger(estimateTokens('some ordinary sentence of text')));

  const text = 'Summarise the attached invoice and list the line items.';
  const bare = estimateTokens(text);
  const message = estimateTokens({ role: 'user', content: text });
  assert.equal(message, bare + 4, 'a message carries the chat template overhead');
  const pair = estimateTokens([{ role: 'system', content: 'You are terse.' }, { role: 'user', content: text }]);
  assert.equal(pair, message + estimateTokens({ role: 'system', content: 'You are terse.' }));
  assert.equal(estimateTokens({ messages: [{ role: 'user', content: text }] }), message);
  assert.equal(estimateTokens([text]), bare + 4);
  assert.equal(estimateTokens({ role: 'user', content: text, name: 'ada' }), message + estimateTokens('ada') + 1);

  // content parts, including images
  const parts = [{ role: 'user', content: [{ type: 'text', text }, { type: 'image_url', image_url: { url: 'https://img.example/x.png' } }] }];
  assert.equal(estimateTokens(parts), bare + 4 + 765);
  assert.equal(estimateTokens(parts, { images: { cost: 100 } }), bare + 4 + 100);
  assert.equal(estimateTokens([{ role: 'user', content: [{ type: 'input_image', image: 'b64' }] }]), 4 + 765);
  assert.equal(estimateTokens([{ role: 'user', content: text }], { perMessage: 0 }), bare);

  // tool calls on an assistant message are paid for too
  const withTool = estimateTokens([{ role: 'assistant', content: null, tool_calls: [{ type: 'function', function: { name: 'search', arguments: '{"q":"invoices"}' } }] }]);
  assert.ok(withTool > 4);

  // a long document scales linearly
  const doc = 'The report covers the fiscal year and its three regional segments. '.repeat(50);
  const one = estimateTokens('The report covers the fiscal year and its three regional segments. ');
  const many = estimateTokens(doc);
  assert.ok(many > one * 45 && many < one * 55, 'got ' + many + ' for 50 copies of ' + one);
});

test('estimateTokens handles a megabyte of text quickly', () => {
  const big = 'The quick brown fox jumps over the lazy dog. '.repeat(23900);
  assert.ok(big.length >= 1024 * 1024, 'sample is ' + big.length + ' characters');
  const started = process.hrtime.bigint();
  const tokens = estimateTokens(big);
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  assert.ok(tokens > 200000, 'got ' + tokens);
  assert.ok(ms < budget(20), 'took ' + ms.toFixed(2) + 'ms');
});

test('odd input does not break the estimator', () => {
  assert.ok(estimateTokens('\ud83d\ude80\ud83d\ude80\ud83d\ude80') >= 6);
  assert.ok(estimateTokens('\u0421\u0438\u0441\u0442\u0435\u043c\u0430 \u0437\u0430\u0449\u0438\u0442\u044b') > 3);
  assert.ok(estimateTokens('\ud83d\ude00') > 0, 'a lone emoji still costs something');
  assert.ok(estimateTokens({}) >= 1);
  assert.equal(estimateTokens([]), 0);
  assert.ok(estimateTokens(12345) > 0);
  assert.ok(estimateTokens('\t\t\n\n    ') > 0);
  assert.ok(estimateTokens('a'.repeat(10000)) > 1000);
});

test('model prices resolve by alias, prefix and provider id', () => {
  assert.match(PRICES_AS_OF, /^\d{4}-\d{2}-\d{2}$/);
  for (const name of Object.keys(MODEL_PRICES)) {
    const p = MODEL_PRICES[name];
    assert.ok(typeof p.input === 'number' && p.input > 0, name);
    assert.ok(typeof p.output === 'number' && p.output > 0, name);
    assert.ok(typeof p.cached === 'number' && p.cached > 0 && p.cached <= p.input, name);
  }
  assert.equal(resolveModel('gpt-4o').model, 'gpt-4o');
  assert.equal(resolveModel('gpt-4o-2024-11-20').model, 'gpt-4o');
  assert.equal(resolveModel('gpt-4o-mini-2024-07-18').model, 'gpt-4o-mini', 'the longest prefix wins');
  assert.equal(resolveModel('chatgpt-4o-latest').model, 'gpt-4o');
  assert.equal(resolveModel('GPT-4.1-MINI').model, 'gpt-4.1-mini');
  assert.equal(resolveModel('openai/gpt-5-mini').model, 'gpt-5-mini');
  assert.equal(resolveModel('claude-3-5-sonnet-20241022').model, 'claude-3-5-sonnet');
  assert.equal(resolveModel('anthropic.claude-3-5-sonnet-20240620-v1:0').model, 'claude-3-5-sonnet');
  assert.equal(resolveModel('us.anthropic.claude-sonnet-4-20250514-v1:0').model, 'claude-sonnet-4');
  assert.equal(resolveModel('claude-opus-4-1-20250805').model, 'claude-opus-4');
  assert.equal(resolveModel('models/gemini-2.5-flash').model, 'gemini-2.5-flash');
  assert.equal(resolveModel('gemini-2.5-flash-lite-preview').model, 'gemini-2.5-flash-lite');
  assert.equal(resolveModel('mistral-large-2411').model, 'mistral-large');
  assert.equal(resolveModel('meta-llama/llama-3.3-70b-instruct').model, 'llama-3.3-70b');
  assert.equal(resolveModel('o4-mini').model, 'o4-mini');
  assert.equal(resolveModel('claude-4-sonnet').model, 'claude-sonnet-4');
  assert.equal(resolveModel('claude-sonnet-4-5-20250929').model, 'claude-sonnet-4');
  assert.equal(resolveModel('llama3.1-8b').model, 'llama-3.1-8b');
  assert.equal(resolveModel('gemini-flash-latest').model, 'gemini-2.5-flash');
  assert.equal(resolveModel('unknown-model-9000'), null);
  assert.equal(resolveModel(''), null);
  assert.equal(resolveModel(null), null);
  assert.equal(resolveModel({}), null);
  assert.equal(resolveModel('x'.repeat(500)), null);
  assert.equal(resolveModel('gpt-4omni'), null, 'a prefix only matches on a boundary');
});

test('cost maths', () => {
  const c = costOf({ model: 'gpt-4o', inputTokens: 1_000_000, outputTokens: 500_000 });
  assert.deepEqual(c, { usd: 7.5, input: 2.5, output: 5, model: 'gpt-4o', known: true });

  const cached = costOf({ model: 'gpt-4o', inputTokens: 1_000_000, cachedInputTokens: 400_000, outputTokens: 0 });
  assert.equal(cached.input, 0.6 * 2.5 + 0.4 * 1.25);
  assert.equal(cached.usd, cached.input);

  const small = costOf({ model: 'claude-sonnet-4-20250514', inputTokens: 1200, outputTokens: 350 });
  assert.equal(small.model, 'claude-sonnet-4');
  assert.equal(small.usd, 1200 * 3e-6 + 350 * 15e-6);

  assert.deepEqual(costOf({ model: 'who-knows', inputTokens: 1000, outputTokens: 1000 }), { usd: 0, input: 0, output: 0, model: null, known: false });
  assert.deepEqual(costOf(), { usd: 0, input: 0, output: 0, model: null, known: false });
  assert.equal(costOf({ model: 'gpt-4o' }).usd, 0);
  assert.equal(costOf({ model: 'gpt-4o', inputTokens: -5, outputTokens: Number.NaN }).usd, 0);
  // cached tokens are part of the input count, never more than it
  assert.equal(costOf({ model: 'gpt-4o', inputTokens: 100, cachedInputTokens: 1000 }).usd, costOf({ model: 'gpt-4o', inputTokens: 100, cachedInputTokens: 100 }).usd);
  // provider field names are accepted as they arrive
  assert.equal(costOf({ model: 'gpt-4o', promptTokens: 1000, completionTokens: 1000 }).usd, costOf({ model: 'gpt-4o', inputTokens: 1000, outputTokens: 1000 }).usd);
});

test('a USD budget carries fractions of a cent', () => {
  const b = new CostBudget({ limit: 1, window: 60_000, by: 'usd' });
  let now = 60_000;
  let last = null;
  for (let i = 0; i < 4; i++) {
    last = b.consume('tenant-a', 0.2, now);
    assert.equal(last.allowed, true);
  }
  assert.equal(last.used, 0.8);
  assert.equal(last.remaining, 0.2);
  assert.ok(last.resetMs > 0 && last.resetMs <= 60_000);
  const tiny = b.consume('tenant-a', 0.000_001, now);
  assert.equal(tiny.allowed, true);
  assert.equal(tiny.used, 0.800_001);

  const over = b.consume('tenant-a', 0.5, now);
  assert.equal(over.allowed, false);
  assert.equal(over.used, 0.800_001, 'a refused charge is not counted');
  assert.equal(b.peek('tenant-a', now).used, 0.800_001);
  assert.equal(b.consume('tenant-b', 0.9, now).allowed, true, 'keys are independent');

  // the window slides
  now += 120_000;
  assert.equal(b.peek('tenant-a', now).used, 0);
  assert.equal(b.consume('tenant-a', 0.9, now).allowed, true);

  b.reset('tenant-a');
  assert.equal(b.peek('tenant-a', now).used, 0);
  assert.equal(b.peek('tenant-a', now).remaining, 1);
  assert.equal(b.peek('tenant-a', now).allowed, true);
  b.sweep(now + 600_000);
  assert.equal(b.size, 0);
});

test('a token budget counts whole tokens', () => {
  const b = new CostBudget({ limit: 1000, window: 1000, by: 'tokens', maxKeys: 4 });
  const now = 5000;
  assert.equal(b.consume('u1', 600, now).remaining, 400);
  const denied = b.consume('u1', 600, now);
  assert.equal(denied.allowed, false);
  assert.equal(denied.used, 600);
  assert.equal(denied.remaining, 400);
  assert.equal(b.consume('u1', 400, now).allowed, true);
  assert.equal(b.peek('u1', now).remaining, 0);
  assert.equal(b.peek('u1', now).allowed, false);
  // key table stays bounded
  for (let i = 0; i < 50; i++) b.consume('k' + i, 1, now);
  assert.ok(b.size <= 4, 'got ' + b.size);
  assert.throws(() => new CostBudget({ limit: 0 }), TypeError);
  assert.throws(() => new CostBudget(), TypeError);
});

test('per-request token caps', () => {
  const messages = [{ role: 'system', content: 'You are a helpful assistant.' }, { role: 'user', content: 'Explain backpressure in two sentences.' }];
  const okay = guardRequest({ messages, model: 'gpt-4o-mini', maxInputTokens: 1000, maxOutputTokens: 500, maxTokens: 300 });
  assert.equal(okay.ok, true);
  assert.equal(okay.id, null);
  assert.equal(okay.model, 'gpt-4o-mini');
  assert.ok(okay.inputTokens > 10 && okay.inputTokens < 60);

  const huge = guardRequest({ messages: [{ role: 'user', content: 'word '.repeat(5000) }], maxInputTokens: 1000 });
  assert.equal(huge.ok, false);
  assert.equal(huge.id, 'llm.input-too-large');
  assert.ok(huge.inputTokens > 1000);
  assert.match(huge.detail, /limit 1000/);

  const loud = guardRequest({ messages, maxInputTokens: 1000, maxOutputTokens: 500, outputTokens: 4000 });
  assert.equal(loud.ok, false);
  assert.equal(loud.id, 'llm.output-too-large');

  assert.equal(guardRequest({ messages }).ok, true, 'no limits, no refusal');
  assert.equal(guardRequest({}).ok, true);
  assert.equal(guardRequest().inputTokens, 0);
  assert.equal(guardRequest({ messages, model: 'nope-1' }).model, null);
});
