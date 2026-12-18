# Changelog

All notable changes are recorded here. Versions follow [semantic versioning](https://semver.org).
A rule that starts refusing requests it used to accept is treated as a breaking change only when
it affects the `balanced` sensitivity; `strict` and `paranoid` may gain rules in minor versions.

## Unreleased

### Fixed

- **Upload content inspection never ran.** `lib/privacy/files.js` judges the bytes of every file
  part - a program or a server-side script under any name, two formats in one file, script in an
  SVG or an uploaded HTML file, a PDF that acts when it opens, an archive that unpacks outside its
  folder - but nothing ever called its `bind()`, so `settingsFor()` returned `null` and the whole
  layer was unreachable. Uploads were judged by name, declared type and size only, which is not
  what the README promised. The firewall now binds it at startup, under
  `uploads.scanContent` (on), `uploads.scanBytes` (`'32kb'`), `uploads.maxScannedFiles` (4),
  `uploads.maxArchiveEntries` and `uploads.archiveBombRatio`. A `photo.jpg` carrying
  `<?php system($_GET["c"]); ?>` and an `logo.svg` carrying `<script>` are refused; a file whose
  bytes merely are not the format its name claims is **recorded, not refused**
  (`upload.type-mismatch`), because people rename files and browsers guess types.
- **Runtime-guard rules were never declared, so five of them refused requests they were only
  meant to record.** `path.outside-app-root`, `template.request-source`, `deser.code-in-document`,
  `crlf.response-header` and `proto.unsafe-key` have certainty `app`, which means `learn`; because
  their descriptors were not registered, the policy resolved them through the pattern family that
  shares their prefix (`path.*`, `deser.*`, ...), and every one of those blocks. The visible effect:
  `protectFs({ roots: [...] })` refused every request whose handling triggered a lazy `require()`
  of a dependency - `express.json()` loading `iconv-lite` on the first request with a body - and
  the failed require never cached, so the application stayed broken for all body-carrying traffic.
  The guards' rules are now registered with their own certainty, and `ironwall report` lists them.
- **A finding on a streaming body ignored the state of its rule.** Large or chunked bodies are
  inspected while the application reads them; that path refused on any finding, so
  `rules: { modes: { ...: 'learn' } }` and the learning module were not honoured for uploads.
  Worse, the first finding stopped the inspection of the rest of the body, so a part that tripped
  a recording-only rule hid every part after it. Both paths (`lib/guard.js`, the fetch adapter in
  `lib/adapters/web.js`) now ask the policy, and the multipart parser reads on past a finding it
  was told not to act on.
- **Open-redirect checking could be switched off from the query string.** Only redirect targets
  that matched one of the request values the context keeps were judged, and the list stops at 16.
  Sixteen throwaway parameters starting with `/` therefore hid the seventeenth:
  `?a1=/x&...&a16=/x&next=//evil.example` shipped a `Location` nobody checked. The overflow is now
  remembered, and a target that cannot be tied to a value any more is judged on its own.
- **`protectFs` missed a traversal the application added a suffix to.** The taint comparison was
  anchored at the end of the resolved path, so the common
  `path.join(TEMPLATES, name + '.html')` with `name=../../config/secrets` - reading
  `/app/config/secrets.html` - was not recognised. The traversal case is now matched wherever it
  lands in the path, and an absolute value at either end of it; a request path such as
  `/dashboard` is still not treated as a file path.
- **The SQL guard skipped two-character payloads.** `findInjection` ignored request values shorter
  than three characters, so `id=1#` - which comments away every predicate after it, including the
  tenant and owner checks - never reached the analysis. The floor is now two, as in the shell
  guard; `altersQuery()` is what keeps ordinary short values from scoring.
- **`Access-Control-Allow-Origin` was added for origins the application never allowed.**
  `web.corsSubdomains` defaulted to on, and "same site" is decided from the host name: on a shared
  platform (`*.pages.dev`, `*.vercel.app`, `*.github.io`) or after a subdomain takeover, the
  neighbour qualified and could read credentialed responses. It now defaults to off; name the
  origins with `web.corsOrigins`.
- **Credential redaction missed prefixed and bracketed field names.** `new_password=`,
  `old_password=`, `confirm_password=`, `user_token=`, `user[password]=` and `account.api_key=`
  were written to logs and the audit file in clear, because the pattern required a word boundary
  before the name and `_` is a word character.
- A 5xx body whose headers have already been sent (a handler that calls `res.writeHead()` before
  `res.end(err.stack)`) cannot be rewritten; the leak is now reported as `leak.error-detail`
  instead of being skipped silently, and the case is written down in `docs/LIMITATIONS.md`.

## 1.0.0 - 2026-12-18

First release. One call, `ironwall(options)`, starts a request firewall, eight protection modules
and the runtime guards. Nothing that needs knowledge of an application refuses a request until it
has learned that application or been told about it.

### Request inspection

- 199 pattern rules in 17 categories: SQL and NoSQL injection, command and code injection,
  cross-site scripting, path traversal, file inclusion, server-side request forgery, template
  injection, XML external entities, LDAP, XPath, header injection, unsafe deserialisation, JNDI,
  prototype pollution and encoding tricks. `balanced` loads 169 of them, `strict` (the default) 177,
  `paranoid` all 199.
- Normalisation before matching (`lib/normalize.js`): repeated URL decoding, JavaScript escapes
  unescaped before HTML entities are decoded, so a value mixing the two encodings is read the way a
  browser reads it; overlong UTF-8 repair, Unicode folding, invisible and look-alike characters.
- Anomaly scoring with three sensitivities and three modes (`block`, `monitor`, `off`), globally or
  per route; values that each score below the threshold are compared as a sum (`rule.cumulative`).
- Path, query string, headers, cookies, JSON, forms, uploads, compressed bodies, GraphQL documents
  and WebSocket messages are inspected; bodies are held and replayed, or inspected while streaming.

### Protocol and headers

- Request smuggling signals, duplicated and oversized headers, host allowlist, null bytes, path
  tricks, `methodOverride` (default `'strip'`) and framework-internal headers that may not come
  from outside (`protocol.internal-header`).
- `rewriteHeaders` (default `'strip'`) removes `X-Original-URL`, `X-Rewrite-URL`, `X-Original-URI`
  and `X-Forwarded-URI` from every request, trusted peer or not, because a proxy forwards an
  unknown header it was given (`protocol.rewrite-header`).
- `forwardedHost` (default `'strip'`) removes `X-Forwarded-Host` and its relatives when no proxy is
  declared (`protocol.forwarded-host`). Where `allowedHosts` is set, the forwarded host has to pass
  the same list as the `Host` header (`protocol.forwarded-host-not-allowed`).
- An `Accept-Encoding` over 256 bytes is refused (`protocol.accept-encoding`), as are an unknown
  charset or content coding, a duplicated charset and a multi-part `Range`.
- Origin lock for servers behind a CDN: trusted proxy ranges with Cloudflare built in,
  `requireProxy`, a shared secret header. Forwarding headers from an untrusted peer are dropped;
  private and loopback addresses are not counted as one client.

### Abuse controls and bans

- Global and per-route rate limits, sign-in limits per address and per account, scanner-path and
  attack-tool detection, 404 and 403 flood detection.
- `aiCrawlers`: `'block'`, `'limit'` or `{ mode, window, max, allow }` gives each declared crawler
  its own limit per crawler and address (`bot.ai-crawler-limit`); the allow list is matched
  case-insensitively against the operator's published spelling.
- Strikes with decay and escalating bans; IPv6 grouped by /64; banned direct connections dropped at
  accept. A banned or blocklisted client gets one fixed answer: no `Retry-After`, no reason, the
  same body every time. Per-address connection counting treats a key it has no room for as above
  every cap, so filling its table buys an attacker nothing.
- `identify` names the signed-in user, so limits, budgets and extraction counters are kept per
  account rather than per address.

### Browser-side protection

- Security headers and cookie flags where the application set none, open-redirect checks, a
  cache-deception guard, and stack traces and database errors stripped from 5xx answers.
- Cross-site request checks from `Sec-Fetch-Site` and `Origin`, with a `Referer` fallback for
  browsers that send neither (`csrf.referer`, on by default, `csrf.cross-site-referer`). A
  `Referer` that is not an absolute URL on a credentialed state-changing request is refused
  (`csrf.opaque-referer`). No CSRF verdict carries strikes: the address a forged request arrives
  from is the victim's browser.
- Double-submit tokens: `csrf.token` (`cookie`, `header`, `field`, `ttl`, `secret`) and
  `csrf.mode: 'token'`, with `wall.csrfToken(req, res)` and `wall.verifyCsrf(req, body?)`. A valid
  token is accepted as proof of intent in the other modes too.
- Basic credentials are decoded and scanned for injection (`auth.credential-injection`), and a
  credential that can never be valid - a placeholder, an unfilled template, a redacted key - is
  refused with 401 (`auth.placeholder-key`).

### Uploads and GraphQL

- Multipart uploads: declared and real content types, file name and extension checks, size and
  count limits, text fields inspected like any other input.
- GraphQL depth, breadth, alias and directive limits, and a cost model: `maxCost`, `maxTokens`,
  `defaultListSize`, `maxVariableBytes`, `maxVariableDepth`, `persistedOnly`, and a refusal for a
  document with several operations and no `operationName` (`graphql.too-costly`,
  `graphql.variables-too-large`, `graphql.persisted-only`, `graphql.ambiguous-operation`).
  Introspection follows `graphql.introspection: 'auto'`, which refuses it when `NODE_ENV` is
  `production`. The limits apply where the configuration declared GraphQL; elsewhere a GraphQL
  document is reported, not refused. Batch accounting counts real batches, so an order with line
  items or a page of records stays an ordinary body.

### Protection modules

- `lib/modules/` with a fixed contract (`lib/core/modules.js`): a module declares the rules it can
  raise and offers hooks the guard calls at fixed points of a request. Eight ship - `real`, `auth`,
  `web`, `api`, `agentguard`, `learn`, `obs`, `reporting` - adding 20 to 30 rules each, each an
  option of its own name: `ironwall({ web: false })` leaves one out, `ironwall({ api: {} })`
  configures one.
- Every rule is in one of four states: `block`, `guard`, `learn` or `off`. `guard` answers 429 with
  a `Retry-After` and lets the same client through after the wait, or calls `stepUp` so the
  application can ask for a passkey or a one-time code. `learn` records and reports without ever
  refusing, and may add at most 20 to the risk of a request. `wall.policy` moves states at run time;
  `rules: { modes: { ... } }` sets them in configuration. Each finding is judged where it is raised,
  so a finding that only records does not hide the rate limits, the scanner checks, the signature
  engine or the modules behind it.
- `defaultTier` and `routes[].tier` (`public`, `authenticated`, `sensitive`, `critical`) say how
  much accumulated risk a route tolerates; findings that cannot decide alone become signals and
  `score.thresholds` moves the lines.
- The learn store watches an application before it enforces, promotes a rule once it has seen enough
  clean traffic, demotes one seen stopping real clients, and writes what it learned to `.ironwall/`
  (or `IRONWALL_LEARN_DIR`, or nowhere with `learn: { persist: false }`).

### Language-model routes

- `llm.routes` (or a route's `llm`) declares which requests end up in a prompt. On such a route
  every string in the body, the query string and WebSocket messages is scored for prompt-injection
  signals, the scores of distinct signals add up across the request, and invisible characters are
  removed before the application reads the body. Options, each overridable per route: `threshold`,
  `action`, `fields`, `scanQuery`, `scanWebsocket`, `scanHeaders`, `maxStrings`, `maxScanBytes`,
  `aggregate`, `sanitize`, `maxInputTokens`, `conversation`, `output`. Nothing in the layer runs
  until a route is declared.
- `llm.conversation` adds the scores of the turns of one conversation, identified by a header or a
  body field, with a half-life and its own threshold (`llm.conversation-score`). Helpers for
  untrusted context: `fence`, `scanDocument` and `safeContext`.
- The answer is inspected before it is sent: exfiltration images and links, active content,
  credentials, invisible characters, instructions aimed at a downstream agent and verbatim echoes of
  a system prompt. `llm.output.mode` redacts (the default), monitors or blocks. Event streams are
  guarded token by token with a lookbehind window; answers over `output.maxBytes` are reported only.
- Helpers for model output: `scanOutput`, `sanitizeOutput`, `StreamGuard`, `guardStream`,
  `guardAsyncIterable`, `guardResponse`. `npm run train:llm` refits the detector from `test/corpus/`.
- `wall.llm.toolFirewall(spec)` validates the calls a model asks for against a declared schema,
  keeps file arguments inside their base directory and URL arguments off the private network,
  refuses arguments copied out of tainted content, asks for approval where the spec requires it and
  bounds an agent loop in steps, repeats and time (`tool.*`).
- Token and cost accounting: `estimateTokens`, `costOf`, `resolveModel`, `MODEL_PRICES`,
  `PRICES_AS_OF`, `guardRequest`, and `CostBudget` / `wall.costBudget()` for a spend limit per key
  and window, in dollars or tokens.
- The detector is a fitted model over abstract cues rather than a list of wordings. Measured at the
  default threshold: 89.5% of the fitted set, 70.9% of the held-out set and 30.1% of a sealed
  validation set, with 0, 0 and 1 false positives on the matching benign corpora.

### Runtime guards

- `protectDb` refuses a query whose structure is changed by input of the current request
  (PostgreSQL, MySQL/MariaDB, SQLite and SQL Server quoting rules; bound parameters are exempt).
- `wall.protectMongo(client?, { mode, methods })` refuses a query whose operators, `$where` or
  `$function` code, or regular expressions came from the current request; `wall.checkQuery()`
  answers the same without reporting (`nosql.operator-injection`, `nosql.js-injection`,
  `nosql.regex-dos`, `nosql.pipeline-target`).
- `protectShell`, `protectFs` and `protectOutbound` cover command injection, path traversal and
  server-side request forgery at `child_process`, `fs` and `http`/`https`/`fetch`, each taking
  `{ mode: 'block' | 'monitor', allow: [...] }`. `wall.runInContext(req, fn)` restores the request
  context for frameworks that lose it.
- `safePath`, `wall.fetch` (pinned, redirect-checked client), `checkSql`, an egress allowlist, a
  prototype-pollution canary, and `cmdi.backtick-value`, `ssrf.internal-service-port` and
  `ssrf.numeric-internal` for arguments on their way to these sinks.
- `ironwall.safe` / `wall.safe` for the places a firewall cannot see: `shellArg`, `pathSegment`,
  `sqlIdentifier`, `htmlAttr`, `ldapFilter`, `ldapDn`, `xpath`, `csvCell`, `luceneQuery`,
  `safeMerge`, `safeAssign`, `safeSet`, `safeJson`, `run` and `runSync`.

### Integrations

- Express/Connect middleware, `attach(server)` for any `http`, `https` or `http2` server, a Fastify
  plugin, Koa middleware, web-standard fetch handlers, `ws` and Socket.IO. `wall.ws(wss, opts)` and
  `wall.socketio(io, opts)` take options per server, applied only in the stricter direction than the
  global settings; `maxMessageBytes` is enforced per server, Socket.IO event packets included.
- A TLS helper offers hybrid post-quantum key exchange where the runtime supports it.

### Operator surface and CLI

- `wall.report()` and `npx ironwall report` say what is on and in which state; `npx ironwall
  coverage` scores each route, `npx ironwall decisions` lists what only the team can decide,
  `npx ironwall apply` writes decisions back, `npx ironwall gate` fails a build on a score.
- `npx ironwall doctor` checks the runtime and start-up settings, warning when either snapshot in
  the package (the Node.js security-release baseline, the Cloudflare address ranges) is over 120
  days old. `npx ironwall audit` checks a project's `package.json` and lock file,
  `npx ironwall check "<value>"` shows how the engine scores a value, `npx ironwall scan "<text>"`
  scores text for prompt injection (`--threshold`, `--json`, exit 1 at or above the threshold),
  `npx ironwall rules` lists the rules, `npx ironwall pq` reports post-quantum support.
- `response.exposeReason` (`false`, `true`, `'auto'`), `response.contact` and `response.format`
  shape the refusal body.
- Observability: counters, a latency histogram, a Prometheus rendering, an incident timeline per
  client and a hash-chained audit log, all in process and bounded.

### Examples, TypeScript and packaging

- Runnable examples in `examples/`, and `docs/CONFIGURATION.md`, `docs/MODULES.md`,
  `docs/THREAT-COVERAGE.md`, `docs/LIMITATIONS.md` and `docs/TEST-RESULTS.md` cover the surface.
- TypeScript declarations for CommonJS and ES modules. No dependencies, no install scripts.

### Measured

451 automated tests pass on Node.js 26.15.0. Added processor time per request, with every module
on: 4.8 µs for a GET with browser headers, 18.5 µs for a 659-byte JSON POST. With a 5 ms handler at
32 connections: -4.5% requests per second and +0.38 ms median latency for the GET, +0.2% and
+0.04 ms for the JSON POST.

### Known limits

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the full list. Two to weigh before deploying:

- Prompt-injection detection generalises poorly to wordings it has not seen; treat it as a signal,
  not as a boundary.
- Rate-limit and ban state is per process: across processes or hosts, each counts on its own.
