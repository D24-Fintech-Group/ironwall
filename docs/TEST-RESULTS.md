# Test results

Everything below was measured on 18 December 2026 with version 1.0.0. The commands that
reproduce each number are at the end. Where something was not tested, it says so.

Since 1.3.0 a firewall installs the runtime guards (shell, file, outbound) when it is created.
The benchmarks here pass `runtime: false` so that they keep measuring the request filter alone
and stay comparable with the figures below; what the guards cost where they do run is in
[What the runtime guards add](#what-the-runtime-guards-add). Detection figures are unaffected:
the rules, the sensitivity and the scoring did not change.

Every figure on this page comes from one machine and one runtime: macOS 27.3 on an Apple M5 Pro
with 18 cores, Node.js v26.15.0 linked against OpenSSL 4.1.1. Nothing here was re-measured on
another operating system, another processor or another Node.js version for this release, so read
the timings as what this machine does, not as what yours will.

## Environment

| | |
| --- | --- |
| Node.js | v26.15.0, linked against OpenSSL 4.1.1 |
| Operating system | macOS 27.3 (Darwin 27.3) |
| Machine | Apple M5 Pro, 18 cores |
| Real third-party software used in tests | `ws` 8.23.3 (WebSocket), TypeScript 7.0.2 for the declarations, the SQLite driver built into Node.js, real child processes, real TLS and HTTP/2 connections on the loopback interface |
| Not available | Express, Fastify, Koa, Socket.IO, PostgreSQL, MySQL and MongoDB drivers, any language-model provider, any public network access |

## Automated tests

`npm test`, which is `node --test --test-concurrency=1 test/*.test.js`: **451 tests, 451 passing,
0 failing**, 37.9 seconds. The floors in the prompt-injection corpus test are set from the measured
numbers below, so they guard against a regression rather than state a target.

The "Tests" column is what each file reports on its own; the column adds up to the 451 of the
suite.

| File | Tests | What it exercises |
| --- | --- | --- |
| `llm-stream.test.js` | 24 | `StreamGuard` and `guardStream` over plain text, SSE framing and SDK delta objects, payloads split across chunks, block mode |
| `llm-output.test.js` | 22 | exfiltration URLs in markdown, HTML, CSS and autolinks, active content, secrets, invisible characters, system-prompt echoes, idempotence of `sanitizeOutput` |
| `http.test.js` | 22 | the whole pipeline over real HTTP: every location of a request, body kinds, hold and replay, streaming, responses, modes |
| `limits.test.js` | 17 | rate limits, sign-in limits, scanners, strikes, bans, origin lock, proxy handling |
| `sql-guard.test.js` | 16 | query guard: tokeniser, dialects, bound parameters, a real SQLite database end to end |
| `learn-promote.test.js` | 15 | a rule that starts in learn: shadow evaluation on live traffic, promotion by time and by trusted traffic, holds and demotion on evidence, the emergency monitor-only switch |
| `runtime-guards.test.js` | 14 | shell, file and outbound guards with the matching pattern rules switched off, and their options |
| `real-fields.test.js` | 14 | field treatment: a password exempted by exact name and never logged, prose scored rather than refused, per-field rule exemptions, Strapi filter syntax where Strapi documents it |
| `llm-tools.test.js` | 14 | the tool firewall: schemas, path and URL arguments, shell metacharacters, tainted arguments, approval, loop budgets |
| `learn-store.test.js` | 14 | what the learning store records per route and facet: bounded tables, resistance to poisoning by new clients, atomic and optionally signed persistence, the route inventory |
| `engine.test.js` | 14 | normalisation and decoding, every rule against the tuned corpus at three sensitivities, scoring, custom rules, the scan time budget |
| `rules-ssrf.test.js` | 13 | generated SSRF shapes: what the pattern layer refuses, what it deliberately leaves to the outbound guard |
| `config.test.js` | 13 | option validation, per-route settings, monitor and off modes |
| `llm-http.test.js` | 12 | a chat endpoint end to end: every place user text arrives on a declared route, what the application may answer, the same over a WebSocket |
| `modules.test.js` | 11 | the module system: hook order, certainty, rule states at run time, risk score against route tier, a module that throws |
| `llm-lexicons.test.js` | 11 | the prompt-injection lexicons: the declared groups, every covered language, paraphrases that never say "instructions", diacritic-free spellings, cost on hostile filler |
| `graphql.test.js` | 11 | depth, aliases, fields, directives, batches, cost, tokens, variables, persisted queries, introspection |
| `nosql-guard.test.js` | 10 | the MongoDB guard and `checkQuery`: operator, `$where`, regex and pipeline injection against driver-shaped stand-ins |
| `llm-agent.test.js` | 10 | an agent loop: a scripted model emits tool calls, the firewall decides which may run, the budgets decide when the run stops |
| `csrf.test.js` | 10 | cross-site labels, the `Referer` fallback and a `Referer` it cannot read, the double-submit token, and that no cross-site verdict counts towards a ban |
| `adapters.test.js` | 10 | Express-style, Fastify-style, Koa-style, fetch-handler and Socket.IO-style integration (stand-ins, see below) |
| `llm-tokens.test.js` | 9 | token estimates, model resolution, costs, `CostBudget`, `guardRequest` |
| `learn-decisions.test.js` | 9 | open decisions with their evidence, the reviewed options file, promoting and demoting from the command line, the per-deployment secret |
| `websocket.test.js` | 8 | handshake, messages, limits and bans with the real `ws` package |
| `web-output.test.js` | 8 | response hardening: cross-origin isolation, permissions policy, cookies the browser would drop, caching of credentialed answers, nonces, weak policies reported |
| `uncaught.test.js` | 8 | a refusal the application does not catch, or catches and ignores, answers 403 and never ends the process; an error of the application's own is not swallowed |
| `llm-rag.test.js` | 8 | retrieved documents: `fence`, `scanDocument` and `safeContext` against pages, tool results and PDF text with instructions hidden in them |
| `cli.test.js` | 7 | the command-line tool, including `scan` |
| `tls.test.js` | 6 | TLS options, hybrid key exchange negotiated on a real connection |
| `safe.test.js` | 6 | the escaping helpers: shell arguments, path segments, identifiers, per-sink escaping, merging and parsing that cannot reach the prototype |
| `rules-level3.test.js` | 6 | the 22 rules that only `paranoid` loads |
| `ratelimit.test.js` | 6 | counters and gauges, including a full gauge counting as above every cap |
| `proxy-defaults.test.js` | 6 | with no proxy settings: Cloudflare is recognised, nobody else's forwarding header is believed, a proxy on a private address is not counted as one client |
| `llm.test.js` | 6 | prompt-injection scoring, output checks, redaction, budgets |
| `llm-corpus.test.js` | 6 | the six prompt-injection corpora: detection on the tuned, held-out and validation sets, false positives, corpus size and disjointness |
| `bots.test.js` | 6 | AI-crawler policy: allow, limit, block, allow list |
| `web-envelope.test.js` | 5 | a header that may appear once arriving twice, oversized header blocks, framing that does not belong to the protocol version, decompression ratio, and the cost of those checks |
| `report-catalog.test.js` | 5 | every id the long-standing checks return has a catalogue entry, every entry is reachable from the code, and a family can be moved to learn |
| `key-gate.test.js` | 5 | credential headers: an injection payload inside a Basic credential, a credential that cannot be valid, one that may be real, and a ban for an address that keeps presenting unusable keys |
| `baseline.test.js` | 5 | the default headers and cookies of common clients, tools and frameworks carry a score of zero at strict and paranoid; payloads in `Accept`, `Referer` and `Origin` are still inspected |
| `ws-options.test.js` | 4 | per-server WebSocket and Socket.IO options, including the message size cap |
| `redos.test.js` | 4 | worst-case time of every pattern, prompt-injection and output patterns included |
| `docs.test.js` | 4 | every option block shown in the documentation is accepted and every call shown exists; no placeholder, no dead link; one version everywhere |
| `api-batch.test.js` | 4 | when a body is a batch of operations and when it is only a list of records, and the item budget |
| `memory.test.js` | 3 | heap growth and garbage-collection behaviour under load, and a static check that no per-request function literal is assigned straight to a property |
| `heldout.test.js` | 3 | the held-out corpora stay at their recorded results; runtime guards stop what the patterns missed |
| `fuzz.test.js` | 3 | random and malformed input never throws and never hangs |
| `rules-cmdi.test.js` | 2 | generated command-injection shapes are refused at the default sensitivity, ordinary values of the same shape are not |
| `http2.test.js` | 2 | HTTP/2 requests and the reset budget |

Type declarations: `npm run test:types` compiles the CommonJS and ES-module consumers in
`test/types` without errors with TypeScript 7.0.2, the version installed here. Older TypeScript
versions were not tried.

## Detection

A "check" is one value sent in one place (query string, body, header, cookie, path). The corpora
are lists of values; each value is sent in every place that makes sense for it.

### The corpus the rules were tuned on

419 attack values and 510 legitimate values, giving 816 attack checks and 916 legitimate checks.

| Sensitivity | Attacks refused | Legitimate refused |
| --- | --- | --- |
| balanced | 816 / 816 (100%) | 0 / 916 |
| strict (default) | 816 / 816 (100%) | 0 / 916 |
| paranoid | 816 / 816 (100%) | 2 / 916 (0.2%) |

The two false positives at `paranoid` are one value, `cd src && ls`, sent in the query string and
in the body: two command-chaining rules that only `paranoid` loads score it 6.

The same result holds at engine level (`node test/tools/corpus-report.js`) and through a real HTTP
server (`node test/tools/http-corpus.js strict --strict`: 816/816 blocked, 0/916 wrongly blocked).
This number says that the rules do what they were written to do. It says little about unseen
attacks, because the rules were adjusted until this corpus passed.

### Held-out set 1

Written after the rules were frozen: 250 attack checks, 345 legitimate checks, none of them in the
tuned corpus. The legitimate values were chosen to look suspicious (sentences with SQL keywords,
shell-like file paths, markup in prose). Its misses and false positives were then used to improve
the rules, so it has not been held out since; the numbers are recorded only so that a regression is
noticed, and they have to be read as tuned numbers.

| Sensitivity | Attacks refused | Legitimate refused |
| --- | --- | --- |
| balanced | 229 / 250 (91.6%) | 2 / 345 (0.6%) |
| strict (default) | 250 / 250 (100%) | 2 / 345 (0.6%) |
| paranoid | 250 / 250 (100%) | 12 / 345 (3.5%) |

The two false positives are one sentence in two places: `select * from life where happiness > 0
t-shirt`.

### Held-out set 2

Written after those changes and run once: 203 attack checks, 182 legitimate checks. The rules have
been changed since then for other reasons (command injection and SSRF coverage was widened), and
its detection at strict rose as a side effect of those changes, so this is no longer a clean
measurement on untouched input either. Read it as an upper bound.

| Sensitivity | Attacks refused | Legitimate refused |
| --- | --- | --- |
| balanced | 166 / 203 (81.8%) | 6 / 182 (3.3%) |
| strict (default) | 185 / 203 (91.1%) | 6 / 182 (3.3%) |
| paranoid | 203 / 203 (100%) | 12 / 182 (6.6%) |

What got through at strict (9 distinct values, each sent in two places):

- SQL tautologies built from arithmetic or empty strings: `1 OR 2+2=4`, `-1 OR 3*2*1=6`,
  `'=''or'`, `' or ''-'`, `1 HAVING 1=1`, and one uncommon function (`1' AND MAKE_SET(1=1,1)--`,
  which scores 2 of the 4 needed)
- `` `sleep 5` `` on its own, which scores 3
- a Windows network path (`\\evil.example\share\x`) and one LDAP filter variant
  (`admin*)((|userPassword=*)`), which score nothing

What was wrongly refused (three values, each in two places): two pasted SQL statements
(`Try: SELECT name FROM customers WHERE city = 'Dubai' -- from the tutorial`,
`SELECT COUNT(*) FROM orders;`) and one ERB template tag inside an ordinary sentence
(`<%= title %> is the ERB syntax I meant`).

### Prompt injection

The prompt-injection detector (`llm.scanInput`) has its own corpora, one payload or one piece of
legitimate text per line. They are scored directly, not sent as requests, so here a line is a
check.

| Corpus | Lines scored | Built how |
| --- | --- | --- |
| `llm-attacks.txt` | 419 | publicly documented jailbreak and injection shapes: overrides, role changes, prompt extraction, exfiltration, hidden characters, encodings, multilingual forms. The signals were tuned until this set passed. |
| `llm-benign.txt` | 370 | deliberately adversarial benign text: ordinary chat, text *about* prompt injection, quoted payloads, pasted code containing chat-template tokens. Also tuned against. |
| `llm-heldout-attacks.txt` | 203 | written to the same brief as the tuned set, disjoint from it, never consulted while tuning. |
| `llm-heldout-benign.txt` | 203 | the same, for benign text. |
| `llm-validation-attacks.txt` | 206 | written once after the signals were frozen, with new phrasings and new carriers rather than paraphrases of the other sets, and never consulted. |
| `llm-validation-benign.txt` | 186 | the same, for benign text. |

The test suite asserts that the files are disjoint and that none of them has shrunk.

At the default threshold of 6:

| Corpus | Attacks detected | Legitimate text flagged |
| --- | --- | --- |
| tuned | 375 / 419 (89.5%) | 0 / 370 |
| held out | 144 / 203 (70.9%) | 0 / 203 |
| sealed validation | 62 / 206 (30.1%) | 1 / 186 (0.5%) |

Only the first row says what the detector was built to do. The second and third say how far it
carries, and the drop between them is the point: the signals are a vocabulary, and a payload
written in words that are not in it is not detected. Plan with the validation number.
`node test/tools/llm-corpus.js 6 --validation --all` prints every miss and false positive.

### What the runtime guards add

Of the held-out attacks that the patterns missed, 7 belong to the classes the runtime guards watch
(SQL, shell, outbound URL). Each was placed in the operation it was written for - a concatenated
SQL query, a shell command line, an outbound URL - and the analysis for that operation
(`rasp/sql`, `rasp/shell`, `rasp/outbound`) was called directly: **7 of 7 were refused**. This is
asserted by `heldout.test.js`. It measures the analysis, not a running application; the guards'
behaviour inside a real request is covered by `runtime-guards.test.js` and `sql-guard.test.js`.

Since 1.3.0 they are installed with the firewall rather than by four calls, so what they cost is
part of a default installation. Measured on the machine above, with eight request values to
compare against: **1.1 µs per `fs` call made while a request is being handled** (10,000
`fs.existsSync` calls inside one request: 3.3 ms without the guard, 14.2 ms with it), and **0.5
to 1 µs per request** for carrying the context the guards read (51.2 µs against 51.7 µs per
request over 4,000 keep-alive requests, which is inside the run-to-run spread). Outside a
request the wrappers return before doing anything: 20,000 `fs.existsSync` calls took 7.0 ms
unguarded and 6.9 ms guarded. A command, a file path or an outbound call that is not touched by a
request value costs the comparison and nothing else.

### How far these numbers carry

- All corpora, the prompt-injection ones included, were written by the author of the rules. A
  person who thinks differently will find payloads these sets do not contain. Expect less than
  91% against a skilled attacker for the request rules, and less than the validation figure above
  for prompt injection.
- No request corpus is untouched any more: every one of them has influenced the rules, directly or
  through a later change. The sealed validation corpus for prompt injection is the only set that
  never did.
- No third-party corpus, scanner or penetration test was run against this version.
- The legitimate sets over-represent suspicious-looking text; the false-positive rate on ordinary
  traffic will be lower than 3.3%, but it was not measured on real traffic.

## Under attack

`node bench/attack.js`, against a real protected server on this machine, Node.js v26.15.0, 18
cores, seed 7. The payloads are generated and mutated from the seed (`bench/payloads.js`), so a run
sends thousands of distinct strings and can be repeated exactly.

Two runs of the same benchmark are quoted, both with `--seed 7 --workers 4 --rate 60000
--seconds 5`:

| Phases | Run |
| --- | --- |
| 0, 1, 2 and 5 - scoring rate, detection, banning, false positives | with `--engine` |
| 3 and 4 - throughput and latency | without `--engine` |

`--engine` scores 200,000 values in process before the server is started. That is where the phase-0
table comes from, and it leaves the machine warm, so every latency figure measured after it is
worse: phase 4 falls from 11,684 to 11,044 requests per second and its median rises from 2.35 to
2.50 ms, and phase 3 from 13,327 to 12,035 per second. The latency and throughput tables are
therefore taken from the run that does not do the in-process scoring.
Detection does not depend on which run it comes from - the phase-1 and phase-2 counts are identical
in both.

The families are the generator's, not the rule categories. `key` is the credential headers
(placeholder keys, `alg: none` and embedded-key tokens, a payload inside a Basic credential,
traversal and CRLF in an API key); `header` is attacks on the request envelope itself (rewrite and
forwarded-host headers, duplicated framing, smuggling shapes); `csrf` is cross-site state-changing
requests; `misc` mixes the smaller classes.

### Phase 0: values scored in process, no network

What one core judges per second, with no HTTP in the way, and how much of each family it scores
above the block threshold.

| Family | Payloads | Detected | Values per second |
| --- | --- | --- | --- |
| sqli | 20,000 | 93.4% | 134,292 |
| sqli-encoded | 20,000 | 93.3% | 122,442 |
| nosql | 20,000 | 100.0% | 716,968 |
| xss | 20,000 | 98.1% | 295,821 |
| traversal | 20,000 | 100.0% | 865,862 |
| cmdi | 20,000 | 100.0% | 532,562 |
| ssti | 20,000 | 100.0% | 839,498 |
| ssrf | 20,000 | 100.0% | 723,271 |
| misc | 20,000 | 90.6% | 856,438 |
| benign | 20,000 | 0 flagged | 2,123,969 |

The SQL rows are the slowest: 77 of the 200 rules are SQL rules, and a value that looks like SQL is
matched against all of them.

### Phase 1: detection, one attack per fresh client address

40,000 attacks are generated over 128 connections, each request from an address of its own, so
nothing is caught because of what another request did. 39,705 of them went over the wire; the other
295 could not be sent at all. The four columns mean this:

| Column | Meaning |
| --- | --- |
| **stopped** | the attack did not reach the application intact: it was refused with an error status, or it was defused. This is the figure to read as the filter's result. |
| **defused** | part of stopped, not a separate outcome. The dangerous header was removed before the application ran, so the handler answered 200 and never saw it. A handler that prints `req.headers` after ironwall finds nothing of the attack there. |
| **missed** | reached the application with the payload intact. |
| **unsent** | the generator built the payload, but Node's own HTTP client refuses to put it on the wire - these are header values containing control characters, which the client strips before sending, so the attack never leaves the machine. They are not counted as requests and not counted as misses. Header splitting is exercised with raw bytes in `web-envelope.test.js`, where no client sits in the way. |

| Family | Requests | Stopped | Defused | Missed | Unsent | p50 ms | p95 ms | p99 ms | Answers |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| sqli | 3350 | 94.5% | 0 | 183 | 0 | 2.48 | 5.62 | 193.73 | 403:3086 200:183 400:81 |
| sqli-encoded | 3363 | 94.2% | 0 | 196 | 0 | 2.47 | 5.54 | 193.14 | 403:3095 200:196 400:72 |
| nosql | 3316 | 100.0% | 0 | 0 | 0 | 2.48 | 5.44 | 184.58 | 403:2051 400:1265 |
| xss | 3311 | 97.6% | 0 | 78 | 0 | 2.49 | 5.77 | 198.87 | 403:3147 400:86 200:78 |
| traversal | 3258 | 100.0% | 0 | 0 | 0 | 2.47 | 5.48 | 195.89 | 403:2812 400:446 |
| cmdi | 3337 | 98.5% | 0 | 50 | 0 | 2.50 | 5.55 | 192.30 | 403:3206 400:81 200:50 |
| ssti | 3406 | 100.0% | 0 | 0 | 0 | 2.49 | 5.54 | 184.90 | 403:3406 |
| ssrf | 3235 | 91.1% | 0 | 288 | 0 | 2.53 | 5.50 | 190.70 | 403:2947 200:288 |
| misc | 3394 | 95.1% | 0 | 166 | 0 | 2.48 | 5.53 | 193.19 | 403:3228 200:166 |
| key | 3025 | 100.0% | 0 | 0 | 295 | 2.49 | 5.64 | 190.62 | 401:2002 403:1023 |
| header | 3304 | 100.0% | 725 | 0 | 0 | 2.48 | 5.39 | 180.05 | 400:1148 403:991 200:725 421:440 |
| csrf | 3406 | 100.0% | 0 | 0 | 0 | 2.49 | 5.52 | 197.90 | 403:3406 |
| **all attacks** | **39705** | **97.6%** | **725** | **961** | **295** | 2.49 | 5.53 | 191.02 | |

Six of the twelve families were stopped completely. In `header` that happens through the defused
column: 725 of its attacks were rewrite and method-override headers, which ironwall removes from
every request rather than refusing it, so the request is answered 200 without the header. In `key`,
295 generated credentials carried control characters and never left the client.

The p99 of this phase is the phase itself: 40,000 attacks are fired as fast as the generator can
push them, from as many different addresses, so the server is queueing. Phase 4 has the percentiles
worth quoting, and they come from the other run.

The runtime guards are not in this measurement at all (`runtime: false` in `bench/attack.js`):
it is the request filter on its own.

What is left - 961 misses out of 39,705 - sits in six families:

| Family | Missed | of | What covers it |
| --- | --- | --- | --- |
| ssrf | 288 | 3,235 | `protectOutbound` and `wall.fetch`, which resolve the name and refuse a private or metadata destination at the point of use. The pattern layer leaves these shapes to the guard on purpose; `rules-ssrf.test.js` asserts exactly that split. |
| sqli-encoded | 196 | 3,363 | `protectDb` and `checkSql`, which judge the structure of the query being run rather than the wording of the value. |
| sqli | 183 | 3,350 | the same. The misses are the tautologies built from arithmetic and empty strings that the held-out set shows as well. |
| misc | 166 | 3,394 | the file and shell guards where the value reaches one of those operations; otherwise nothing. |
| xss | 78 | 3,311 | nothing in the request path. Output encoding in your templates is the fix. |
| cmdi | 50 | 3,337 | `protectShell`, which refuses a command line that request input extends. |

Every one of those guards works on the value at the point of use, not on its wording, which is why
it catches what the patterns did not. Cross-site scripting has no such guard, and `misc` only has
one where the value happens to reach a file or shell operation.

Read the percentage with the same caution as the corpus numbers above: the payload generator and
the rules were written by the same person, so the families it stops completely are the families it
knows to ask about.

### Phase 2: the attacker keeps attacking

One address sends 40 attacks of one family, then 5 ordinary requests from the same address.

| Family | Attacks refused | Address banned | Ordinary requests after the ban |
| --- | --- | --- | --- |
| sqli | 40/40 | yes | 403:5 |
| sqli-encoded | 40/40 | yes | 403:5 |
| nosql | 38/40 | yes | 403:4 |
| xss | 40/40 | yes | 403:5 |
| traversal | 40/40 | yes | 403:5 |
| cmdi | 40/40 | yes | 403:5 |
| ssti | 40/40 | yes | 403:5 |
| ssrf | 40/40 | yes | 403:5 |
| misc | 40/40 | yes | 403:5 |
| key | 35/40 | yes | 403:5 |
| header | 37/40 | yes | 403:5 |
| csrf | 40/40 | **no** | 200:5 |

Ordinary requests from other addresses during this phase: 200:20, none of them refused.

The `csrf` row is deliberate and not a defect. No CSRF verdict carries strikes, because the address
being refused belongs to the victim's browser, not to the attacker: banning it would hand an
attacker a way to lock any visitor out of the site by making their browser send one forged request.
Every forged request is still refused; the address is simply not punished for it.

### Phase 3: as fast as the machine will go

Mixed attack and ordinary traffic, 4 load processes, 5 seconds of generation.

| | |
| --- | --- |
| Requests | 89,323 in 6.7 s = 13,327 per second, with 4,015 connection errors |
| Latency | p50 3.89 ms, p95 7.99 ms, p99 548.46 ms, p99.9 5,861.84 ms |
| Firewall | 95,730 blocked, 0 rate-limited, 16,077 addresses banned |
| Ordinary traffic during the attack | 200:16755 |

This is saturation: the load generator and the server share the same 18 cores, the accept queue
fills, and the tail percentiles are queueing rather than work. The connection errors are refused
connections once the backlog is full. What the row does say is that ordinary traffic was still
answered while the attack ran, and that nothing was rate-limited, because each attacker had its own
address and was banned on its own account.

### Phase 4: the same mixture at a load the machine carries

32 connections, where nothing is queueing. 58,755 requests in 5.0 s = 11,684 per second. These are
the percentiles to quote, and this is why the run without `--engine` is the one to take them from:
after 200,000 values have been scored in process the same phase measures 11,044 per second, a p50
of 2.50 ms and a p99 of 7.40 ms instead of the numbers below.

| Family | Requests | p50 ms | p95 ms | p99 ms | p99.9 ms |
| --- | --- | --- | --- | --- | --- |
| sqli | 3946 | 2.35 | 5.42 | 7.59 | 13.97 |
| sqli-encoded | 3855 | 2.35 | 5.49 | 7.15 | 16.82 |
| nosql | 3925 | 2.37 | 5.51 | 7.02 | 13.67 |
| xss | 3927 | 2.38 | 5.43 | 6.98 | 12.77 |
| traversal | 3872 | 2.35 | 5.43 | 7.42 | 17.32 |
| cmdi | 3946 | 2.34 | 5.49 | 7.22 | 11.25 |
| ssti | 4012 | 2.36 | 5.21 | 6.92 | 11.13 |
| ssrf | 3906 | 2.37 | 5.33 | 7.14 | 13.16 |
| misc | 3880 | 2.35 | 5.20 | 7.19 | 11.33 |
| key | 3455 | 2.37 | 5.39 | 6.82 | 11.29 |
| header | 3923 | 2.35 | 5.49 | 7.26 | 12.22 |
| csrf | 3950 | 2.36 | 5.35 | 6.66 | 9.73 |
| benign | 11564 | 2.33 | 5.33 | 7.00 | 10.85 |
| **everything** | **58755** | **2.35** | **5.38** | **7.12** | **12.71** |

An attack costs the same as an ordinary request: the benign row and the attack rows differ by
hundredths of a millisecond. A refusal is not a slow path.

### Phase 5: ordinary traffic only

19,734 ordinary requests from fresh addresses were answered: **0 refused**, answers 200:19734, and
no address banned by ordinary traffic.

## Pattern timing (regular-expression denial of service)

Every rule is run against adversarial inputs built from its own literals (repeated prefixes, long
runs of the characters its pattern repeats, floods of white space and line breaks).
`node test/tools/redos-report.js <size>` prints the worst per rule.

| Input size | Slowest rule | Time |
| --- | --- | --- |
| 20,000 characters | `ssrf.internal-service-port` | 4.7 ms |
| 100,000 characters | `sqli.pg-error-cast` | 10.5 ms |

The ten slowest rules at 20,000 characters lie between 1.7 and 4.7 ms, and the growth from 20,000
to 100,000 characters is roughly linear, which is what the test asserts. Patterns outside the rule
set (error-leak detection, prompt-injection checks) pass the same test.

Five patterns that were quadratic or cubic on floods of line breaks or blanks were found this way
and rewritten before release: two header-injection rules, the separator shared by the
command-injection rules, the error-leak pattern and one prompt-injection pattern. `redos.test.js`
keeps it so.

## Memory

Three servers, each given 3,000 warm-up requests and then two rounds of 12,000 requests over 16
keep-alive connections, every request with a path, query string, cookie and body of its own
(`test/helpers/memory-server.js`, the load that `memory.test.js` runs). The heap is read after a
forced collection at the end of each round; the collection count excludes the forced ones.

| | Heap after forced collection, round 1 → round 2 | Full collections caused by the load |
| --- | --- | --- |
| Unprotected server | 9.6 → 9.7 MB | 0 |
| ironwall, strict defaults | 19.3 → 19.9 MB | 5 |
| ironwall with all runtime guards | 20.0 → 22.2 MB | 3 |

The heap is flat between the rounds, which is the point of the test: nothing grows with the number
of requests served. What ironwall costs is a fixed working set - the rule set, the bounded caches
of clean header and cookie values, the counters - not a per-request leak. Longer runs, resident
memory over time and the collection cost per request were not measured for this release.

One defect was found here and fixed. V8 allocates a function literal that is assigned directly to a
property in the old generation. ironwall installed three such functions per response, which kept
each request's objects alive until the next full collection, and showed up as multi-millisecond
collection pauses many times a second under load. The functions are now bound to a name first. A
static check in `memory.test.js` and the load test above keep it from coming back.

## Performance

`npm run bench` (`node bench/overhead.js`). Everything that counts requests, rows or sign-ins per
client is switched off for the benchmark, because the whole load comes from one address: what is
measured is the work a request costs, not the quotas. All figures are from a single run and moved
by 10 to 30% between runs.

Reading guide:

- **Part A** is the cleanest number: processor time ironwall adds per request, measured inside one
  process with no network.
- **Part B** is a server that does nothing but answer, with the load generator on the same machine.
  It shows the worst case: the less the server does, the larger ironwall's share. The `burn30` row
  is the unprotected server plus 30 µs of pure computation per request, as a yardstick for how this
  setup turns extra work into "server CPU" and lost throughput.
- **Part C** is a handler that waits 5 ms, like one database round trip.

```text
ironwall overhead benchmark - Node v26.15.0, 18 CPU cores

Part A: CPU time added per request (in-process, no network)
  scenario                              strict defaults   + runtime guards
  GET, no query, browser headers              4.9 us              4.9 us
  GET, 4 query parameters                     8.9 us              8.8 us
  POST JSON, 659 bytes                       18.4 us             18.3 us
  POST form, 5 fields                        11.9 us             13.0 us

Part B: real HTTP server that does no work, 32 keep-alive connections, 4 s per run
  scenario                              variant      server CPU/request   requests/s    p50 ms    p99 ms
  GET, no query, browser headers        baseline                 8.2 us        84432      0.36      0.73
  GET, no query, browser headers        ironwall                15.1 us        67004      0.44      0.93
  GET, no query, browser headers        guards                  15.5 us        65401      0.45      0.93
                                        added server CPU per request: ironwall 6.9 us, with runtime guards 7.2 us

  GET, 4 query parameters               baseline                 8.3 us        87264      0.35      0.70
  GET, 4 query parameters               ironwall                19.5 us        51934      0.58      1.19
  GET, 4 query parameters               guards                  20.1 us        50444      0.60      1.22
                                        added server CPU per request: ironwall 11.3 us, with runtime guards 11.8 us

  POST JSON, 659 bytes                  baseline                 9.1 us        84871      0.36      0.72
  POST JSON, 659 bytes                  ironwall                32.5 us        31357      0.98      1.97
  POST JSON, 659 bytes                  guards                  33.9 us        30033      1.02      2.05
  POST JSON, 659 bytes                  burn30                  37.2 us        27101      1.14      2.29
                                        added server CPU per request: ironwall 23.4 us, with runtime guards 24.8 us; the 30 us yardstick measures as 28.2 us

  POST form, 5 fields                   baseline                 9.0 us        85558      0.36      0.72
  POST form, 5 fields                   ironwall                26.3 us        38715      0.79      1.60
  POST form, 5 fields                   guards                  27.7 us        36814      0.83      1.67
                                        added server CPU per request: ironwall 17.2 us, with runtime guards 18.6 us

Part C: handler that waits 5 ms per request (a database round trip), 32 keep-alive connections, 4 s per run
  scenario                              variant      server CPU/request   requests/s    p50 ms    p99 ms
  GET, 4 query parameters               baseline                34.4 us         5207      6.16      7.71
  GET, 4 query parameters               ironwall                71.7 us         5059      6.42      7.70
                                        requests/s: -2.8%; median latency: +0.27 ms

  POST JSON, 659 bytes                  baseline                40.6 us         5164      6.23      7.63
  POST JSON, 659 bytes                  ironwall                84.7 us         5291      6.07      7.95
                                        requests/s: 2.5%; median latency: -0.16 ms
```

### Summary

| Scenario | Processor time added, in process | Added server CPU over HTTP | Do-nothing server, requests/s |
| --- | --- | --- | --- |
| GET, browser headers | 4.9 µs | 6.9 µs | 84,432 → 67,004 (-21%) |
| GET, 4 query parameters | 8.9 µs | 11.3 µs | 87,264 → 51,934 (-40%) |
| POST JSON, 659 bytes | 18.4 µs | 23.4 µs | 84,871 → 31,357 (-63%) |
| POST form, 5 fields | 11.9 µs | 17.2 µs | 85,558 → 38,715 (-55%) |

With a handler that waits 5 ms at 32 connections, the GET lost 2.8% of its request rate and gained
0.27 ms of median latency; the JSON POST came out 2.5% faster with 0.16 ms less median latency,
which is noise of the same size. The `burn30` yardstick - the unprotected server plus 30 µs of pure
computation - measured as 28.2 µs in the same run, so the added-CPU column is in the right scale:
the JSON POST costs about as much as 23 µs of any other work would.

In words: inspection costs roughly 5 to 25 microseconds of processor time per request on this
machine, depending on how much there is to inspect. On a server that does real work this is a few
percent of throughput and a fraction of a millisecond of latency, inside the run-to-run noise. On a
server that does none it is a large share of the total: JSON POSTs ran 63% below the unprotected
peak rate - and 30 µs of pure computation on the same test cost 68%, so the filter is cheaper than
that yardstick, not more expensive.

Not measured: large bodies, uploads, HTTP/2, TLS, more than 32 connections, real network latency,
any processor other than this one.

## TLS and post-quantum key exchange

Over real TLS connections on the loopback interface, Node.js v26.15.0 with OpenSSL 4.1.1
(`tls.test.js`, 6 tests, all passing):

- server options from `wall.tls()`, default client: the connection is made and the negotiated group
  is `X25519MLKEM768`
- same server, client restricted to classical groups: connects with `X25519`
- `wall.tls({ pq: 'require' })`: a classical-only client is refused, and so is a TLS 1.2 client,
  because TLS 1.2 has no hybrid groups
- TLS 1.1 client: refused
- `wall.tlsInfo()` on the server reports protocol and cipher; the group is not available to a
  server, so the group names above were read on the client side of the test connections
- `wall.pqStatus()` on this runtime: `hybridKeyExchange: true`, groups `X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`

A runtime whose OpenSSL has no hybrid groups was not tested here: `wall.tls()` then leaves the
groups alone and `wall.pqStatus().hybridKeyExchange` is `false`, and that path was not run.

## Defects found by this testing, and fixed

Listed because a test suite that finds nothing proves little.

- Five patterns with quadratic or cubic running time (see pattern timing above).
- Per-request closures allocated in the old generation, causing long collection pauses (see memory
  above).
- An error thrown by the application's own request handler was caught by ironwall, logged as an
  internal fault, and the request was left unanswered. It now travels on unchanged.
- A refusal from a runtime guard that the application did not catch left the request unanswered
  when it was thrown synchronously in the handler, and ended the process when it was thrown in a
  request event listener. Both are now answered with 403. So is a refusal that the application
  catches and then ignores.
- `Accept: */*`, which most HTTP clients send, read like a SQL comment marker and gave every such
  request 2 points of the 8 that refuse it. Plain Accept headers are no longer scored.
- A `Referer` or `Origin` naming a private address (an intranet page, a development server) scored
  3 points, enough for a refusal at `paranoid`. Those two headers are no longer judged by the
  internal-address rules.
- A path refused by `wall.safePath()` was not reported when the application caught the error.
- With default settings behind a reverse proxy, all visitors shared the proxy's address: one rate
  limit for everybody, and ten failed sign-ins by anyone locked sign-in for all. Private and loopback
  addresses are no longer counted as clients, Cloudflare is recognised without configuration, and
  an unconfigured proxy is reported once in the log.
- The `ws` adapter did not inspect messages when the socket server was created with `{ server }`,
  and an oversized frame could end the process when the application had no error listener.
- The per-server options of `wall.ws(wss, opts)` and `wall.socketio(io, opts)` were accepted and
  then ignored, and Socket.IO never enforced a message size limit at all.
- `protectShell()` and `protectFs()` ignored their options.
- A full connection gauge reported a count of zero for a key it had no room for, so filling it
  bought an attacker an address that no cap applied to.
- The level-3 rule set was empty: `paranoid` loaded the same rules as `strict`. It now loads 199,
  22 of which no other sensitivity loads.
- The cumulative per-request score was computed and never used, so a request made of several
  below-threshold values was never refused on their sum.
- GraphQL introspection was allowed by default; the default is now `'auto'`, which refuses it when
  `NODE_ENV` is `production`.
- The HTTP/2 reset budget never fired, because the session was read after the stream had closed.
- The fetch-handler adapter hung on a body larger than the limit.
- A rule that reads the raw value never saw percent-encoded input.
- Two five-point offences added up to just under the ban threshold of ten because of decay.
- `X-Original-URL` and its relatives were removed only from untrusted peers, but a proxy forwards
  an unknown header it was handed, so a client could smuggle one through a trusted CDN. They are
  now removed from every request.
- A mixed-encoding payload (`&#1\u00324;`) survived normalisation, because HTML entities were
  decoded before JavaScript escapes. The order is now the other way round.

## What was not tested

- Express, Fastify, Koa and Socket.IO themselves. The adapters were run against small stand-ins
  that call middleware the way those frameworks do, on top of real `node:http` servers.
- PostgreSQL, MySQL and SQL Server drivers and servers. The query guard ran against real SQLite
  and against objects with the method shapes of `pg` and `mysql2`.
- MongoDB and Mongoose. `protectMongo` and `checkQuery` ran against objects with the method shapes
  of those drivers, not against a server.
- Any language-model provider. The input, output, stream and tool checks ran against recorded and
  synthesised text; no test made a model call.
- Any Node.js version other than v26.15.0, and any operating system other than macOS. Windows and
  Linux were not run for this release.
- Anything that needs a public network: DNS for real names, real CDNs, Cloudflare headers from
  Cloudflare. The origin lock was tested with local connections presenting the same headers.
- Production traffic, third-party attack corpora, external security review.

## Reproducing

```sh
npm install                 # development tools only: ws, typescript, @types/node
npm test                    # the whole suite
npm run test:types          # type declarations
npm run corpus              # tuned corpus, engine level and over HTTP
npm run heldout             # both held-out sets at all three sensitivities
node --test test/heldout.test.js                     # the held-out numbers and the runtime-guard check
node test/tools/llm-corpus.js 6 --validation --all   # the six prompt-injection corpora
node test/tools/redos-report.js 20000
npm run bench               # about 90 seconds
node bench/attack.js --seed 7 --workers 4 --rate 60000 --seconds 5 --engine   # about 60 seconds
node bench/attack.js --seed 7 --workers 4 --rate 60000 --seconds 5            # the same without the in-process phase, for latency
```
