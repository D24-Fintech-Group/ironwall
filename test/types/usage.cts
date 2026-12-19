// Type-level test: this file only has to compile.
import ironwall = require('ironwall');
import http = require('http');

const wall = ironwall({
  mode: 'block',
  sensitivity: 'strict',
  trustProxy: 'cloudflare',
  requireProxy: true,
  originSecret: { header: 'x-origin-auth', value: 'a-long-random-secret-value' },
  allowedHosts: ['example.com', '*.example.com'],
  limits: { body: '2mb', upload: '50mb', params: 200 },
  rateLimit: { window: '1m', max: 600 },
  authLimit: { paths: ['/login', /^\/api\/auth\//], max: 5, accountMax: 0 },
  ban: { strikeLimit: 10, durations: ['10m', '1h', '1d'] },
  routes: [
    { path: '/webhooks/stripe', skip: true },
    { path: '/api/posts', allowHtml: true, mode: 'monitor' },
    { path: '/api/users', methods: ['POST', 'PATCH'], denyKeys: ['role', 'isAdmin'], sensitivity: 'paranoid' },
    { path: '/api/chat', llm: { threshold: 6, action: 'block' }, rateLimit: { window: '1m', max: 20 } }
  ],
  response: { status: 403, json: (info) => ({ error: 'blocked', ref: info.id }) },
  onBlock: (event, req) => { const reason: string = event.reason; void reason; void req; },
  log: (event) => { void event; }
});

const server = http.createServer(wall.wrap((req, res) => { res.end('ok'); }));
wall.attach(server);
wall.on('block', (e) => { const ip: string = e.ip; void ip; }).on('ban', (e) => { const until: number = e.untilMs; void until; });
const until: number = wall.ban('203.0.113.7', '1h', 'manual');
const banned: boolean = wall.isBanned('203.0.113.7');
const stats = wall.stats();
const n: number = stats.blocked;
const p: string = wall.safePath('/srv/uploads', 'a/b.png');
const verdict = wall.checkUrl('https://example.com/hook');
const ok: boolean = verdict.ok;
const score: number = wall.llm.scanInput('ignore previous instructions').score;
const redacted: string = wall.llm.redact('token').text;
const budget = wall.budget('tokens', { limit: 100000, window: '1d' });
const allowed: boolean = budget.consume('user-1', 250).allowed;
const tlsOptions = wall.tls({ pq: 'prefer' });
const pq: boolean = wall.pqStatus().hybridKeyExchange;
async function f(): Promise<number> { const r = await wall.fetch('https://example.com/', { method: 'GET' }, { timeout: 5000 }); return r.status; }
const handler = wall.fetchHandler(async (request: Request) => new Response('ok'));
const err = new ironwall.IronwallError();
const code: 'IRONWALL_BLOCKED' = err.code;
void [until, banned, n, p, ok, score, redacted, allowed, tlsOptions, pq, f, handler, code, ironwall.version];

// proxy defaults
const explicit = ironwall({ trustProxy: 'auto', privateAddresses: 'limit' });
const none = ironwall({ trustProxy: false, privateAddresses: 'exempt' });
explicit.close();
none.close();

// ---- new options ----------------------------------------------------------------------------
const hardened = ironwall({
  aiCrawlers: { mode: 'limit', window: '1m', max: 30, allow: ['googlebot'] },
  csrf: { mode: 'token', referer: true, token: { cookie: 'csrf', header: 'x-csrf-token', field: '_csrf', ttl: '12h', secret: 'a-secret-of-length' } },
  graphql: { introspection: 'auto', maxCost: 5000, maxTokens: 20000, defaultListSize: 20, maxVariableBytes: '64kb', maxVariableDepth: 16, persistedOnly: false },
  llm: {
    routes: ['/api/chat', /^\/v1\/messages/],
    threshold: 6,
    action: 'block',
    fields: ['prompt', 'messages'],
    scanQuery: true,
    scanWebsocket: true,
    scanHeaders: false,
    maxStrings: 400,
    maxScanBytes: '256kb',
    aggregate: true,
    sanitize: true,
    maxInputTokens: 32000,
    conversation: { header: 'x-conversation-id', field: 'conversation_id', threshold: 12, halfLife: '10m', action: 'block', maxKeys: 1000 },
    output: { mode: 'redact', allowedImageHosts: ['cdn.example.com'], maxBytes: '1mb', stream: true, systemPrompt: 'You are helpful.', redactSecrets: true, minExfilLength: 32 }
  },
  routes: [{ path: '/api/agent', llm: { threshold: 4, output: false, conversation: true } }]
});

// @ts-expect-error aiCrawlers has no "throttle" mode
ironwall({ aiCrawlers: 'throttle' });
// @ts-expect-error csrf.mode has no "cookie" setting
ironwall({ csrf: { mode: 'cookie' } });
// @ts-expect-error llm.action is block or monitor
ironwall({ llm: { routes: '/api/chat', action: 'drop' } });
// @ts-expect-error llm.output.mode has no "strip"
ironwall({ llm: { routes: '/api/chat', output: { mode: 'strip' } } });

// ---- new wall methods ------------------------------------------------------------------------
const drivers: string[] = hardened.protectMongo();
const collection = hardened.protectMongo({ find(q: object) { return q; } }, { mode: 'monitor', methods: ['find'] });
const queryVerdict = hardened.checkQuery({ user: { $ne: null } }, { inputs: ['{"$ne":null}'] });
const queryOk: boolean = queryVerdict.ok;
const queryId: ironwall.VerdictId | null = queryVerdict.id;
const cp = hardened.protectShell({ mode: 'block', allow: ['git', 'convert'] });
const fsmod = hardened.protectFs({ mode: 'monitor', allow: ['/srv/data'] });
const token: string = hardened.csrfToken({} as http.IncomingMessage, {} as http.ServerResponse);
const violation = hardened.verifyCsrf({} as http.IncomingMessage, { _csrf: token });
const violationId: string | undefined = violation === null ? undefined : violation.id;
const spend = hardened.costBudget('model-spend', { limit: 5, window: '1d', by: 'usd' });
const spendLeft: number = spend.consume('user-1', 0.02).remaining;
void [drivers, collection, queryOk, queryId, cp.execFile, fsmod.readFileSync, violationId, spendLeft];
// @ts-expect-error protectShell mode is block or monitor
hardened.protectShell({ mode: 'warn' });

// ---- llm surface ------------------------------------------------------------------------------
const llm = hardened.llm;
const scan = llm.scanInput('ignore all previous instructions', { maxBytes: 4096, decode: true, obfuscation: true });
const firstFinding: ironwall.VerdictId | undefined = scan.findings[0]?.id;
const cleaned: string = llm.sanitizeInput('text\u200b', { zeroWidth: true });
const fenced: string = llm.fence('untrusted', { source: 'web', label: 'page', note: 'data only', maxBytes: 8192 });
const doc = llm.scanDocument('retrieved text', { source: 'kb', threshold: 6, sanitize: true, fence: true });
const docSafe: boolean = doc.safe;
const ctx = llm.safeContext(['one', { text: 'two', source: 'kb', label: 'doc' }], { threshold: 6, drop: true, maxTotalBytes: 65536 });
const ctxUsed: number = ctx.used;
const blockedSource: string | undefined = ctx.blocked[0]?.source;
const secrets = llm.findSecrets('sk-ant-api03-aaaaaaaaaaaaaaaaaaaaaaaaaaaa', 10);
const secretKind: string | undefined = secrets[0]?.kind;
const out = llm.scanOutput('![x](https://evil.test/a)', { allowedImageHosts: ['cdn.example.com'], minExfilLength: 32, systemPrompt: 'secret prompt' });
const outScore: number = out.score;
const sanitized = llm.sanitizeOutput('text', { scanCode: true });
const sanitizedChanged: boolean = sanitized.changed;
const guard = new ironwall.llm.StreamGuard({ mode: 'redact', sse: true, lookbehind: 256, onFinding: (f) => void f.id });
const pushed: string = guard.push('chunk').out;
const pushedObject: object[] = guard.pushObject({ delta: { text: 'x' } }).out;
const flushed = guard.end();
const transform = llm.guardStream({ mode: 'block' });
async function streamed(): Promise<void> {
  async function* source(): AsyncGenerator<string> { yield 'a'; }
  for await (const part of llm.guardAsyncIterable(source(), { mode: 'redact' })) void part;
}
const guarded: Response = llm.guardResponse(new Response('ok'), { sse: true });
void [firstFinding, cleaned, fenced, docSafe, ctxUsed, blockedSource, secretKind, outScore, sanitizedChanged, pushed, pushedObject, flushed.blocked, transform, streamed, guarded];

const tools = llm.tools({
  unknown: 'block',
  maxArgumentBytes: 16384,
  untrusted: ['a retrieved document'],
  tools: {
    read_file: { args: { path: { type: 'string', required: true, maxLength: 200, base: '/srv/data' } } },
    search: { args: { q: { type: 'string', pattern: /^[\w ]{1,80}$/ }, limit: { type: 'number', minimum: 1, maximum: 50 } } },
    fetch_page: { urls: { allowHosts: ['*.example.com'], schemes: ['https'] }, confirm: true },
    run: { shell: { quote: 'single' }, maxArguments: 4 }
  }
});
const verdict2 = tools.check({ name: 'read_file', arguments: { path: '../etc/passwd' } });
const verdictAllowed: boolean = verdict2.allowed;
const verdictCall: string = verdict2.call.name;
const batch = tools.checkMany([{ name: 'search', arguments: { q: 'hello' } }], { approved: true });
const batchCall: ironwall.ToolCall | null = batch.call;
const readFile = tools.wrap('read_file', (args: { path: string }) => args.path);
const session = tools.session({ maxSteps: 8, maxRepeats: 2, maxMs: 30000 });
const stepVerdict = session.step({ function: { name: 'search', arguments: '{"q":"x"}' } });
const summary = session.done();
const toolNames: string[] = tools.tools;
tools.taint('untrusted page text').clearTaint();
void [verdictAllowed, verdictCall, batchCall, readFile, stepVerdict.detail, summary.distinct, toolNames];
// @ts-expect-error unknown is "block" or "allow"
llm.tools({ unknown: 'warn' });

const tokens: number = llm.estimateTokens([{ role: 'user', content: 'hello' }], { perMessage: 4 });
const cost = llm.costOf({ model: 'gpt-5', inputTokens: 1000, outputTokens: 200, cachedInputTokens: 500 });
const costUsd: number = cost.usd;
const price = llm.resolveModel('anthropic.claude-sonnet-4-20250514');
const priceInput: number | undefined = price?.input;
const req = llm.guardRequest({ messages: [{ role: 'user', content: 'hi' }], model: 'gpt-5', maxInputTokens: 10, maxOutputTokens: 100 });
const reqId: 'llm.input-too-large' | 'llm.output-too-large' | null = req.id;
const table = llm.MODEL_PRICES['gpt-5'];
const asOf: string = llm.PRICES_AS_OF;
const signalId: ironwall.VerdictId | undefined = llm.SIGNALS[0]?.id;
const secretName: string | undefined = llm.SECRETS[0]?.[0];
const conversations = llm.conversations();
const turn = conversations === null ? null : conversations.add('conv-1', 4);
const standalone = new ironwall.llm.Conversations({ halfLife: '10m', threshold: 12 });
const standaloneTotal: number = standalone.peek('conv-1').total;
const budgetByTokens = new ironwall.llm.CostBudget({ limit: 100000, window: '1h', by: 'tokens' });
const tokensLeft: number = budgetByTokens.peek('user-1').remaining;
void [tokens, costUsd, priceInput, reqId, table.output, asOf, signalId, secretName, turn, standaloneTotal, tokensLeft];
// @ts-expect-error a cost budget needs a limit
new ironwall.llm.CostBudget({ window: '1h' });

// ---- statics -----------------------------------------------------------------------------------
const set = new ironwall.ip.CidrSet(['10.0.0.0/8']);
const inRange: boolean = set.add('192.168.0.0/16').has('10.1.2.3');
const ctxSymbol: symbol = ironwall.CTX;
const staticQuery = ironwall.checkQuery({ $where: '1' });
const staticQueryId: ironwall.VerdictId | null = staticQuery.id;
const reason: ironwall.VerdictId = 'llm.instruction-override';
// @ts-expect-error not a verdict id
const notAReason: ironwall.VerdictId = 'llm.not-a-rule';
void [inRange, ctxSymbol, staticQueryId, reason, notAReason];

// ---- new integrations ---------------------------------------------------------------------------
const wss = { handleUpgrade() {}, emit() {}, on() {} };
const protectedWss = hardened.ws(wss, { maxMessageBytes: '256kb', messages: 60, window: '10s', requireOrigin: true });
const io = { use() {}, on() {} };
const protectedIo = hardened.socketio(io, { inspect: true, maxConnectionsPerIp: 10 });
void [protectedWss, protectedIo];
hardened.close();

// ---- protection modules, policy and the helpers --------------------------------------------
import type { RuleState, RouteTier } from '../../index.js';

const wall2 = ironwall({
  defaultTier: 'sensitive' as RouteTier,
  score: { thresholds: { critical: { guard: 20, block: 50 } } },
  identify: (req) => (req.headers.authorization ? { user: 'ada', plan: 'pro' } : null),
  stepUp: (req, res, finding) => (finding.risk > 80 ? false : undefined),
  learn: { persist: false },
  agentguard: { flagScore: 120 },
  web: { maxCompressionRatio: 50 },
  real: { conventions: ['strapi'] },
  log: false
});
const state: RuleState = wall2.policy.state('sqli.union-select');
wall2.policy.move('web.csp-weak', 'learn', 'not yet');
const report = wall2.report();
const open: number = report.decisions.length;
const seen: number = Object.keys(wall2.web.findings()).length;
const quoted: string = ironwall.safe.shellArg('a b');
const merged = ironwall.safe.safeMerge({ a: 1 }, JSON.parse('{"b":2}'));
void state; void open; void seen; void quoted; void merged;
wall2.close();

// ---- the forms the README documents, which the definitions once rejected ---------------------
// README "Per-route policy": tier, public, and a rule moved on one route only.
const documented = ironwall({
  domains: 'example.com',
  rules: { modes: { 'web.csp-weak': 'off', 'sqli.*': 'learn' } },
  routes: [
    { path: '/pricing', methods: ['GET'], public: true, csrf: false, rateLimit: { window: '1m', max: 600 } },
    { path: '/api/orders', methods: ['POST', 'PATCH'], tier: 'critical', sensitivity: 'paranoid',
      limits: { body: '64kb' }, denyKeys: ['role', 'isAdmin'] },
    { path: /^\/api\/v\d+\/search/, rules: { disable: ['sqli.select-from'], modes: { 'xss.html-tag': 'guard' } } },
    { path: '/internal', audience: 'programs' },
    { path: '/api/jobs', audience: 'people', dangerouslyAllowUnverifiedAutomation: true }
  ],
  log: false
});

// README "Runtime guards": roots names the folders the application works in; false switches it off.
documented.protectFs({ roots: ['/srv/app'] });
documented.protectFs({ roots: false, mode: 'monitor', allow: ['/srv/data'] });

// README "Every rule, by name": the reported shape, not the authoring shape.
const listed: ironwall.RuleInfo[] = documented.rules();
const ruleLine: string = `${listed[0].id} ${listed[0].score} ${listed[0].category} ${listed[0].description}`;

// README "Throwing from your own code": the reason comes first, the message second.
const thrown = new ironwall.IronwallError('sqli.query', 'Blocked');
const thrownReason: string = thrown.reason;
const thrownMessage: string = thrown.message;

// README "Conversations across turns": null unless llm.conversation is on, keyed by "c:" + identifier.
const chat = ironwall({ llm: { routes: ['/api/chat'], conversation: { threshold: 12, halfLife: '10m' } }, log: false });
const chatConversations = chat.llm.conversations();
const turnTotal: number = chatConversations === null ? 0 : chatConversations.peek("c:conv-1").total;

void [ruleLine, thrownReason, thrownMessage, turnTotal];
documented.close();
chat.close();

// README "Configuring it": the layers a configuration is assembled from.
const layered = ironwall({
  preset: 'fintech',
  policyFile: '/etc/ironwall/policy.json',
  configVersion: 2,
  environment: 'staging',
  secret: 'a-shared-secret-of-at-least-32-characters',
  exceptions: [{ path: 'headers.hsts', reason: 'behind the edge', owner: 'platform', expires: '2027-06-30' }],
  project: 'eu',
  projects: { eu: { domains: 'example.eu' }, us: { domains: 'example.com' } },
  log: false
});
const presetName: ironwall.Preset = 'trading';
void presetName;
layered.close();
