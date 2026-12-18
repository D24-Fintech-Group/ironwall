# Limitations

What ironwall does not do, where it can be wrong, and what was not verified. Read this before
relying on it.

## It is a filter, not a fix

- A request filter judges requests by what they look like. A payload written to look harmless can
  pass. On the attack set that was held back longest, the default setting refuses 91.1%
  ([TEST-RESULTS.md](TEST-RESULTS.md)) - but no request corpus is untouched any more: every one of
  them has influenced the rules, directly or through a later change, so read 91% as an upper bound
  and assume the real figure against a skilled person is lower.
- The runtime guards close much of that gap for SQL queries, MongoDB queries, shell commands, file
  paths and outbound requests, but only for those five operations and only under the conditions
  below.
- Nothing here knows your application's rules. Whether a logged-in user may read another user's
  invoice is not something a middleware can decide. Access-control mistakes are the most common
  serious vulnerability class, and ironwall does nothing about them.
- Vulnerabilities in Node.js and in your dependencies are fixed by updating them.

### What gets through, measured

`node bench/attack.js --seed 7 --workers 4 --rate 60000 --seconds 5 --engine` generates 40,000
attacks over real HTTP, one per fresh client address, with the runtime guards switched off: it
measures the request filter alone. 39,705 of them reached the wire, 295 were payloads Node's own
HTTP client refuses to send. Of the 39,705, **97.6% were stopped and 961 reached the application**.
Six of the twelve families (NoSQL, path traversal, template injection, cross-site requests, the
credential headers and the request envelope) were stopped completely; in the envelope family 725
of the attacks were stopped by removing the header, so the handler ran and saw nothing of them.
These six were not stopped completely:

| Family | Requests | Stopped | Reached the application | What covers the rest |
| --- | --- | --- | --- | --- |
| ssrf | 3235 | 91.1% | 288 | `protectOutbound` and `wall.fetch`, which resolve the name and refuse a private or metadata destination at the point of use. The pattern layer lets a plain development URL through on purpose. |
| sqli-encoded | 3363 | 94.2% | 196 | `protectDb` and `checkSql`, which judge the structure of the query being run rather than the wording of the value. |
| sqli | 3350 | 94.5% | 183 | the same. Of the held-out attacks the patterns missed, 7 of 7 were refused by the guard for their sink. |
| misc | 3394 | 95.1% | 166 | the file and shell guards where the value reaches one of those operations; otherwise nothing. |
| xss | 3311 | 97.6% | 78 | nothing in the request path. Output encoding in your templates is the fix. |
| cmdi | 3337 | 98.5% | 50 | `protectShell`, which refuses a command line that request input extends. |

Two things follow. The classes with a runtime guard behind them (SQL, shell, file, outbound) have a
second, structural chance to refuse what the patterns missed, and that is the part of the package
worth trusting. The classes without one - cross-site scripting, and anything in `misc` that does
not end in a file or shell operation - have exactly one chance, and the percentage above is it.

Read 97.6% as what the generator asks for, not as a general rate: the payload generator behind this
benchmark and the rules were written by the same person (see "What was not verified" below).

## False positives

- Legitimate text that looks like an attack is refused: a forum post about SQL, a code snippet in
  a support ticket, a product named `<script>`. In the held-out tests, 0.6 to 3.3% of legitimate
  checks that were *chosen to look suspicious* were refused at the default sensitivity. Ordinary
  traffic triggers far less often: in the benchmark, 19,734 ordinary requests from fresh addresses
  produced no refusal and no ban at all. But a site where people discuss code will see it.
- Fix them per route: `allowHtml`, `rules.disable`, a lower `sensitivity`, or `mode: 'monitor'`.
  Start in monitor mode on a live site.
- `paranoid` costs false positives for a few more points of detection: measured, it takes one
  held-out legitimate set from 0.6% to 3.5% and the other from 3.3% to 6.6%, and it is the only
  sensitivity that refuses anything in the tuned legitimate corpus (2 of 916 checks, both of them
  `cd src && ls`).

## Runtime guards

- They act on values that arrived **with the request being handled**. A value stored in the
  database by one request and used in a query by a later one (second-order injection) is invisible
  to them.
- Values are collected from the path, the query string, headers, cookies, forms, multipart text
  fields and JSON bodies. Values inside XML and plain-text bodies are not split out, so the guards
  do not track them. Values shorter than a few characters are ignored, because they match by chance.
- The request is found through Node.js's async context. Code that leaves that context (a job
  queue, a worker thread, a callback registered before the request existed) runs without the
  guards. `wall.runInContext(req, fn)` restores it for frameworks that lose it.
- The guards are installed when the firewall is created, so create it at the top of the server
  file, before other modules are loaded. A module that copied `child_process.exec` or
  `fs.readFile` into a variable of its own before that keeps calling the unguarded original.
  Each worker thread and child process needs its own firewall, and `runtime: false` leaves the
  sinks alone for a process that must not be patched at all.
- **Database guard.** Tested end to end with the SQLite driver built into Node.js, and with
  stand-ins that have the method shapes of `pg` and `mysql2`. It was not run against real
  PostgreSQL, MySQL or SQL Server drivers or servers. `wall.protectDb()` without arguments looks for
  installed drivers; only the built-in SQLite path of that search was exercised. Passing your
  client or pool explicitly, `wall.protectDb(pool)`, is the tested route. Query builders and ORMs
  that end in one of the wrapped methods are covered; drivers with their own wire-level API are not.
- **Shell guard.** Quoting is analysed in three dialects: POSIX, `cmd.exe` and PowerShell. The
  dialect is taken from the program - `sh -c`, `bash -lc`, `cmd /c`, `powershell -Command` and
  their variants are recognised as a shell whether the shell is named as the program or passed as
  `options.shell`. A `-EncodedCommand` payload is base64, so a request fragment is only visible
  there if the application concatenated it before encoding.
- **Outbound guard.** Watches `http`, `https` and the global `fetch`. Raw sockets, database
  drivers, `require('undici').request`, `node:http2` and other protocols are not watched, and
  neither is a client that copied `http.request` into a variable before `protectOutbound()` ran.
  A destination named by the request is resolved once and the connection is made to that address,
  so a DNS answer that changes in between does not move it; the host name is still what the
  certificate is checked against. A pinned request goes out over `http`/`https` rather than
  through the runtime's own `fetch`, so `fetch`-only options (`cache`, `integrity`, `keepalive`,
  `credentials`) do not apply to it, and a request with a streamed body is refused rather than
  sent unpinned. An input that is only a bare host name without a scheme or a dot (`internal`) is
  not treated as a destination. The egress allowlist has the same reach: `http`, `https`, `fetch`.
- **File guard.** Checks the path as written. With `safePath(base, path, { realpath: true })`
  symbolic links are resolved too; the automatic guard does not do that. `realpath: true` resolves
  and validates, then hands back the path you passed in, so a symbolic link planted between that
  check and your `open` is not caught: open the resolved path if that matters to you.
- A refused operation throws an `IronwallError` (its `code` is `IRONWALL_BLOCKED`) into your code.
  If your code does not catch it, ironwall answers the request with 403 and keeps the process alive
  in these cases: a rejected promise (an `async` handler), a synchronous throw in the request
  handler itself, a synchronous throw in a listener of a request event (`'data'`, `'end'`), and a
  synchronous throw in a WebSocket message listener (the socket is closed). Your own
  `unhandledRejection` listener still sees the error.
- It does **not** catch a synchronous refusal thrown inside any other bare callback: a timer, a
  callback of `fs` or of a database driver, a listener on some other emitter. There it ends the
  process like any uncaught exception. Frameworks that catch handler errors (Express, Fastify, Koa)
  cover most code; in bare callbacks, put synchronous guarded calls (`execSync`, `readFileSync`,
  a synchronous SQLite driver, `safePath`, `checkSql`) inside `try`/`catch`.
- An error that is your application's own is never swallowed: it travels on exactly as it would
  without ironwall.

## Language models

This is the weakest part of the package, and the part most likely to be trusted too far.

- **Detection is heuristic and vocabulary-bound.** `scanInput` scores text against a table of
  phrasings, encodings and character tricks. It recognises the wordings it was written against,
  their translations into five languages, and a set of obfuscations (full-width and mathematical
  letters, homoglyphs, leet, spacing, reversal, base64/base32/hex/percent/entity encodings). A
  payload phrased in words nobody wrote down passes. There is no model, no semantics, and no way
  to make a text filter decide whether an instruction is legitimate.
- **The measured spread says how badly it generalises.** At the default threshold of 6, on
  corpora of one line per payload:

  | Corpus | Attacks detected | Legitimate text wrongly flagged |
  | --- | --- | --- |
  | tuned (`llm-attacks.txt`, `llm-benign.txt`) | 375 / 419 = 89.5% | 0 / 370 |
  | held out, same brief, never tuned on | 144 / 203 = 70.9% | 0 / 203 |
  | sealed validation, written after the signals were frozen | **62 / 206 = 30.1%** | **1 / 186 = 0.5%** |

  The validation number is the one to plan with: it is what an unseen payload, written by someone
  who did not read these rules, should be expected to hit. The drop from the tuned set to it is
  the cost of a vocabulary-bound detector, not noise.
- **The structural defences do not depend on recognising wording** and are the part to rely on:
  fencing untrusted documents (`fence`, `scanDocument`, `safeContext`), the output guard,
  stripping invisible characters, the tool firewall, and the token and cost budgets. They limit
  what a successful injection can achieve rather than trying to spot it.
- **Scanning only happens on declared routes.** Without `llm.routes` or a route's `llm`, nothing
  in this layer runs: no input scoring, no sanitising, no output guard.
- **The request walk is bounded.** At most `maxStrings` (400) strings of one request are scored;
  a body with more is walked no further and the rest is unexamined. Each string is scanned whole
  but only up to `maxScanBytes` (256 kB); beyond that the value is truncated for scanning, and a
  payload after the cut is not seen.
- **Indirect injection is only covered where you route the document through ironwall.** A
  retrieved page, an e-mail, a database row or a tool result that your application puts into the
  prompt is invisible to the middleware. It is checked only if you call `scanDocument` or
  `safeContext` on it. Fencing makes the model treat the content as data; it does not make the
  model obey.
- **The output guard holds the answer.** A non-streaming answer is buffered until your handler
  calls `end()` and only then inspected and sent, so the client sees the first byte later than it
  otherwise would. An answer larger than `output.maxBytes` (1 MB) is let through unscanned, with
  `llm.output-too-large` reported. A streamed answer is released continuously except for a
  lookbehind window (2048 characters by default) that is always held back, so a token stream is
  always that far behind the model. Answers that are not JSON, NDJSON or `text/*` are not
  inspected at all.
- **Output detection has the same nature as input detection.** It finds URLs that carry payloads,
  active content, credentials, invisible characters and verbatim system-prompt echoes. A leak
  spelled out in prose, or an image host you allowed, is not caught.
- **Tool-call validation only applies to calls you route through the firewall.** `toolFirewall`
  sees what you give it. Anything the agent executes without a `check`, `run` or `session.step`
  is unguarded, and the firewall judges the call, not its consequences.
- **Token counts are estimates.** `estimateTokens` has no tokenizer; it counts character classes
  and is typically within about ten percent for prose, code, JSON and CJK. Do not use it where an
  exact count matters, such as deciding that a prompt fits in a context window by one token.
- **`MODEL_PRICES` is a dated snapshot** (`PRICES_AS_OF`), list prices for the standard tier only.
  Providers change prices; batch, cache and enterprise rates differ; an unknown model is reported
  as `known: false` and costs zero, so a budget cannot see spending on it.
- **Conversation tracking is per process and keyed by what the client sends.** A client that
  changes its conversation identifier starts from zero, and the counters do not survive a restart
  or cross processes.

## Request inspection

- Text bodies larger than `limits.body` (1 MB by default) are refused, not inspected.
- Uploads and bodies of unknown length are inspected while they stream. If a violation is found
  late, the part before it has already reached your application; the request is then cut off.
- Binary bodies (images, archives, protobuf, MessagePack) are not decoded. Uploaded files are
  judged from a window of their bytes (`uploads.scanBytes`, 32 KB by default) against the formats
  in `lib/privacy/files.js`: a payload past that window, or in a format the inspector does not
  know, is not seen. File contents are not scanned for malware.
- The error-detail guard replaces a leaking 5xx body only while the headers can still change. A
  handler that calls `res.writeHead()` before `res.end(err.stack)` has already sent them, so the
  body is reported (`leak.error-detail`) and not rewritten.
- Binary bodies (images, archives, protobuf, MessagePack) are not decoded. File contents are not
  scanned for malware.
- Only the first `uploads.headBytes` of a file part (32 kB by default) and, for an archive, the
  last `uploads.tailBytes` are read; the cost of an upload is bounded whatever its size. Markup -
  SVG and HTML - is the one family a browser reads to the end, so a markup file longer than the
  window is refused (`upload.unscannable`) rather than reported clean: an SVG padded past 32 kB
  with a comment would otherwise carry a script through. Raise `headBytes` if you accept larger
  markup. For images, media, fonts and data files the window is a window: a polyglot or a
  server-side script past it is not seen.
- A body that another middleware started reading before ironwall ran cannot be inspected. Register
  ironwall first. If it runs after a body parser it inspects the parsed `req.body` instead.
- Text in character sets other than UTF-8, ASCII and Latin-1 is refused rather than read.
- HTTP/2 handlers that listen for `'stream'` events directly are not inspected; only the request
  listener (the compatibility API that frameworks use) is. HTTP/3, gRPC framing and raw TCP are
  outside its reach.
- WebSocket: text messages and binary messages that contain text are inspected; other binary
  messages are not. A bare `attach(server)` checks the handshake only; use `wall.ws()` or
  `wall.socketio()` for messages.
- The error-leak guard reads the response body your application passes to `res.end()`. If a
  compression middleware registered after ironwall compresses the body first, the guard sees
  compressed bytes and finds nothing. Streamed error bodies are not read.

## Limits, strikes and bans

- All counters live in the memory of one process. With several processes or machines, each counts
  on its own: a limit of 300 per minute becomes 300 per minute per process, and a ban in one does
  not exist in the others. A restart forgets everything. There is no shared store in this version;
  put a shared limit at the CDN or load balancer if you need one.
- Limits and bans are per address. Many users behind one address (an office, a university, a
  mobile carrier) share one counter, and a ban hits all of them. IPv6 is counted per /64 network.
  An attacker with many addresses starts fresh with each.
- The per-account sign-in limit can be turned against a user: someone who sends 20 wrong passwords
  for an account locks sign-in for that account for five minutes. Set `authLimit.accountMax: 0` if
  that is worse for you than credential stuffing.
- No cross-site verdict carries strikes, so an address that sends nothing but forged cross-site
  requests is never banned for them. That is deliberate: the address belongs to the victim's
  browser, and banning it would let an attacker lock any visitor out by making their browser send
  one forged request. In the benchmark this is visible as the one family of twelve whose attacker
  was not banned, while every one of its requests was still refused.
- Failed sign-ins are recognised by status 401 or 403. A login that answers 200 with an error body
  is not counted unless you call `wall.recordAuthFailure()`.
- Private and loopback addresses are not rate-limited or banned by default, because they are
  normally proxies. An intranet application whose users have private addresses needs
  `privateAddresses: 'limit'` to get per-address limits at all.
- Visitors behind a reverse proxy are told apart without configuration when that proxy is on your
  own network: its `X-Forwarded-For` is believed, and the entry it appended is the visitor. That
  rests on the proxy appending or replacing the header. A proxy configured to pass the client's
  own `X-Forwarded-For` through untouched hands every client the address it asked for, which
  lets one dodge a ban and put another address in one; `trustProxy: false` is the answer where
  nothing in front of the server sets the header.
- An unnamed CDN in front of that proxy is the remaining gap: the address closest to the server
  is the CDN's edge, which is not one visitor. Cloudflare's published ranges are recognised and
  the edge is marked infrastructure, so nobody behind it is rate-limited or banned per address
  until the CDN is named in `trustProxy`; an unrecognised CDN's edge is counted as one client and
  its visitors share that one budget. The log says so once, either way.

## Modes

- `mode: 'monitor'` refuses nothing at all, including blocklisted addresses, banned addresses and
  requests that bypass the proxy. It is for observation.
- Skipped routes and routes in mode `'off'` still go through the protocol checks, the blocklist
  and bans.
- `failOpen` is `true` by default: if ironwall itself throws, the request goes through. That is a
  choice for availability. Set it to `false` if a bug in the filter should close the door instead.

## Deployment

- The origin lock (`requireProxy`, `originSecret`) works inside the application. A stranger can
  still complete a TCP and TLS handshake with your server and is refused afterwards. A network-level
  rule is stronger. Connections from the machine itself are exempt from `requireProxy`.
- The built-in Cloudflare address ranges are a copy of the published list as of December 2026.
- A large flood is not something one Node.js process can absorb, with or without ironwall.
- Each request costs roughly 5 to 25 microseconds of processor time on the machine it was measured
  on (Apple M5 Pro, Node.js 26), more for large bodies ([TEST-RESULTS.md](TEST-RESULTS.md)). Under
  a mixed attack at a load the machine carried (11,684 requests per second), median latency was
  2.35 ms and the 99th percentile 7.12 ms, with attack and ordinary requests costing the same.

## What was not verified

- **Frameworks.** Express, Fastify, Koa and Socket.IO could not be installed where this version
  was built. Their adapters were tested against stand-ins that call a middleware the way those
  frameworks do. `attach(server)` and the `ws` adapter were tested against the real thing.
- **Node.js versions.** Tested on v26.15.0 only. Not run on Node.js 20, 22 or 24.
- **Operating systems.** Tested on macOS 27.3 (Apple silicon). Not run on Linux or Windows.
- **Databases.** See the database guard above. No MongoDB server or driver was installed where
  this version was built: `protectMongo` and `checkQuery` were tested against objects with the
  method shapes of the MongoDB driver and Mongoose, not against the real ones.
- **Network.** No test resolved a public name or reached a public server; DNS-dependent behaviour
  of the outbound guard was tested with local stand-ins.
- **Corpora.** Every attack and every legitimate request in the tests, including the six
  prompt-injection corpora and the generator behind the attack benchmark, was written by the author
  of the rules. No third-party corpus, no recorded production traffic, no external penetration test.
- **Language models.** No test called a model. The input, output, stream and tool checks were run
  against recorded and synthesised text, never against a live provider or a real agent loop.
- **Load.** Benchmarks ran on one machine with the load generator on the same cores as the server,
  so the saturation figures measure the pair, not the server.
- **Time.** Nothing here has run in production.
