'use strict';

// Who is calling: AI crawlers that name themselves, and agent stacks that name their framework.

const test = require('node:test');
const assert = require('node:assert/strict');
const { aiCrawler, aiCrawlerName, genericAiAgent, attackTool, VERIFIABLE_CRAWLERS } = require('../lib/scanner');

const UA = {
  gptbot: 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot',
  chatgptUser: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125 Safari/537.36; compatible; ChatGPT-User/1.0; +https://openai.com/bot',
  searchbot: 'Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)',
  claudebot: 'Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)',
  claudeUser: 'Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)',
  claudeSearch: 'Mozilla/5.0 (compatible; Claude-SearchBot/1.0; +Claude-SearchBot@anthropic.com)',
  perplexity: 'Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)',
  perplexityUser: 'Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Perplexity-User/1.0; +https://perplexity.ai/perplexity-user',
  googleExtended: 'Mozilla/5.0 (compatible; Google-Extended)',
  googleOther: 'Mozilla/5.0 (compatible; GoogleOther/1.0)',
  meta: 'meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)',
  bytespider: 'Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)',
  amazonbot: 'Mozilla/5.0 (Linux; like Mac OS X) AppleWebKit/537.36 (KHTML, like Gecko) Mobile/15E148 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)',
  applebot: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17 Safari/605.1.15 (Applebot-Extended/0.1)',
  ccbot: 'CCBot/2.0 (https://commoncrawl.org/faq/)',
  cohere: 'cohere-ai/1.0 (+https://cohere.com)',
  duck: 'Mozilla/5.0 (compatible; DuckAssistBot/1.0; +https://duckduckgo.com/duckassistbot)',
  mistral: 'MistralAI-User/1.0',
  chrome: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  googlebot: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
};

test('the AI crawlers that matter name themselves, and are recognised', () => {
  for (const ua of Object.values(UA)) {
    if (ua === UA.chrome || ua === UA.googlebot) continue;
    assert.ok(aiCrawler(ua) !== null, ua.slice(0, 60));
  }
  // An ordinary browser and the plain search crawler are not AI crawlers.
  assert.equal(aiCrawler(UA.chrome), null);
  assert.equal(aiCrawler(UA.googlebot), null, 'Googlebot indexes for search, Google-Extended is the AI token');
  assert.equal(aiCrawler(''), null);
});

test('each crawler reports the name its operator publishes', () => {
  assert.equal(aiCrawlerName(UA.gptbot), 'GPTBot');
  assert.equal(aiCrawlerName(UA.chatgptUser), 'ChatGPT-User');
  assert.equal(aiCrawlerName(UA.searchbot), 'OAI-SearchBot');
  assert.equal(aiCrawlerName(UA.claudebot), 'ClaudeBot');
  assert.equal(aiCrawlerName(UA.claudeUser), 'Claude-User');
  assert.equal(aiCrawlerName(UA.claudeSearch), 'Claude-SearchBot');
  assert.equal(aiCrawlerName(UA.perplexity), 'PerplexityBot');
  assert.equal(aiCrawlerName(UA.perplexityUser), 'Perplexity-User');
  assert.equal(aiCrawlerName(UA.googleExtended), 'Google-Extended');
  assert.equal(aiCrawlerName(UA.googleOther), 'GoogleOther');
  assert.equal(aiCrawlerName(UA.meta), 'meta-externalagent');
  assert.equal(aiCrawlerName(UA.bytespider), 'Bytespider');
  assert.equal(aiCrawlerName(UA.amazonbot), 'Amazonbot');
  assert.equal(aiCrawlerName(UA.applebot), 'Applebot-Extended');
  assert.equal(aiCrawlerName(UA.ccbot), 'CCBot');
  assert.equal(aiCrawlerName(UA.duck), 'DuckAssistBot');
  assert.equal(aiCrawlerName(UA.mistral), 'MistralAI-User');
  assert.equal(aiCrawlerName(UA.chrome), null);
  // The raw token stays available for logs.
  assert.equal(aiCrawler(UA.claudebot), 'claudebot');
});

test('scraping tools are tools, not crawlers', () => {
  for (const ua of ['Scrapy/2.11 (+https://scrapy.org)', 'sqlmap/1.8#stable', 'Nuclei - Open-source project']) {
    assert.ok(attackTool(ua) !== null, ua);
    assert.equal(aiCrawler(ua), null, ua);
  }
  // A plain HTTP client is neither: it has no intent of its own.
  assert.equal(aiCrawler('python-requests/2.32.3'), null);
  assert.equal(genericAiAgent('python-requests/2.32.3'), null);
  assert.equal(genericAiAgent('node-fetch/1.0 (+https://github.com/bitinn/node-fetch)'), null);
});

test('agent stacks that announce their framework are named, without a verdict', () => {
  assert.equal(genericAiAgent('langchain/0.3.7 python/3.12'), 'LangChain');
  assert.equal(genericAiAgent('llama-index/0.11.0'), 'LlamaIndex');
  assert.equal(genericAiAgent('AutoGPT/0.5.1'), 'AutoGPT');
  assert.equal(genericAiAgent('crewai/0.86.0'), 'CrewAI');
  assert.equal(genericAiAgent('OpenAI/Python 1.59.0 openai-python'), 'openai-python');
  assert.equal(genericAiAgent('anthropic-sdk-python/0.42.0'), 'anthropic-sdk');
  assert.equal(genericAiAgent('node-fetch/3.3.2 langgraph/0.2.0'), 'LangGraph', 'a generic client plus a framework marker');
  assert.equal(genericAiAgent(UA.chrome), null);
  assert.equal(genericAiAgent(''), null);
});

test('published verification data is carried for the crawlers that publish it', () => {
  const cidr = /^(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/;
  for (const [name, info] of Object.entries(VERIFIABLE_CRAWLERS)) {
    assert.ok(/^https:\/\//.test(info.source), name + ' has a source');
    assert.ok(typeof info.operator === 'string' && info.operator.length > 0, name + ' names its operator');
    assert.ok(/^\d{4}-\d{2}-\d{2}$/.test(info.asOf), name + ' is dated');
    for (const r of info.ranges) assert.match(r, cidr, name + ' range ' + r);
    for (const d of info.dns) assert.ok(d.startsWith('.'), name + ' suffix ' + d + ' must start with a dot');
  }
  assert.ok(VERIFIABLE_CRAWLERS.GPTBot.ranges.includes('20.171.206.0/24'));
  assert.ok(VERIFIABLE_CRAWLERS.ClaudeBot.ranges.includes('216.73.216.0/22'));
  assert.equal(VERIFIABLE_CRAWLERS['Claude-User'].ranges, VERIFIABLE_CRAWLERS.ClaudeBot.ranges, 'one published file covers Anthropic\'s crawlers');
  assert.ok(VERIFIABLE_CRAWLERS.GoogleOther.dns.includes('.googlebot.com'));
  assert.equal(VERIFIABLE_CRAWLERS['Google-Extended'].robotsOnly, true, 'a robots.txt token never sends a request');
  // Every name in the map is one the matcher produces.
  for (const name of Object.keys(VERIFIABLE_CRAWLERS)) {
    if (VERIFIABLE_CRAWLERS[name].robotsOnly) continue;
    assert.equal(aiCrawlerName('Mozilla/5.0 (compatible; ' + name + '/1.0)'), name, name);
  }
});

test('matching stays linear on hostile input', () => {
  const nasty = 'GPTBot' + ' '.repeat(5000) + '-'.repeat(5000) + 'claudebot';
  const started = Date.now();
  for (let i = 0; i < 200; i++) { aiCrawlerName(nasty); genericAiAgent(nasty); attackTool(nasty); }
  assert.ok(Date.now() - started < 1000, 'no backtracking blow-up');
});
