# Threat coverage

What ironwall does about each class of attack, which layer does it, and where it stops.

Three words are used throughout:

- **Blocked**: there is a direct protection, on by default, and it is exercised by the test suite.
- **Reduced**: the common forms are caught or the attack is made slower and noisier, but a
  determined attacker has ways around it.
- **Not covered**: nothing in a request filter can help. The last column says what does.

A vulnerability identifier (CVE) names a bug in one version of one piece of software. No
middleware "covers a CVE". What it can do is refuse the requests that exploit a whole class of
bugs, which is how the tables below are organised. Bugs in the software you run are fixed by
updating it; `npx ironwall doctor` and `npm audit` tell you when.

## Layers

| Layer | Sees | Typical use |
| --- | --- | --- |
| Protocol checks | request line, headers, framing | smuggling, host attacks, malformed requests |
| Pattern rules (200; 170 at `balanced`, 178 at `strict`) | every value of a request, after decoding | injection payloads |
| Body inspectors | JSON, forms, multipart, GraphQL | structure attacks, uploads |
| Abuse controls | request counts, response statuses | brute force, scanning, floods |
| Response hardening | status, headers, cookies, error bodies | browser-side attacks, leaks |
| Runtime guards | the query, command, path or URL your code is about to use | injection that got past the patterns |
| Server hardening (`attach`) | connections, HTTP/2 sessions, timeouts | slow and flood attacks |

## Injection

| Attack | Pattern rules | Runtime guard | Level |
| --- | --- | --- | --- |
| SQL injection | 77 rules: boolean and union forms, stacked statements, time and error based probes, comment tricks, dialect functions | `protectDb`: refuses a query whose structure is changed by request input | Blocked for input that arrives in the request being handled. Second-order injection (stored first, used later) is not seen by the guard. |
| NoSQL injection | operator keys (`$where`, `$ne`, `$gt`) in JSON, bracket parameters and strings; JavaScript in `$where` | `protectMongo`: refuses a query whose operators, `$where`/`$function` code or regular expressions came from the current request (`nosql.operator-injection`, `nosql.js-injection`, `nosql.regex-dos`, `nosql.pipeline-target`); `checkQuery` does the same by hand | Blocked for input that arrives in the request being handled. Tested against driver-shaped stand-ins, not a real MongoDB server. |
| Command injection | 20 rules: separators followed by commands, subshells, backticks and backticked values, shell paths, Shellshock, obfuscation | `protectShell`: refuses a command line that request input extends, and option injection into `execFile`/`spawn` arguments | Blocked; the guard assumes POSIX shell quoting |
| Code injection | `eval`-style payloads for Node.js, PHP and Java | none | Reduced |
| Path traversal, file inclusion | `../` in all common encodings, system files, wrappers (`php://`, `file://`) | `protectFs`: refuses a path that request input moves out of its directory; `safePath` | Blocked |
| Server-side request forgery | 12 rules: cloud metadata addresses, internal addresses in every numeric notation and as bare integers, internal service ports, wildcard DNS names, exotic schemes | `protectOutbound`: refuses private destinations named by the request, checked again after DNS resolution; `wall.fetch` pins the address | Blocked for `http`, `https` and `fetch`. Other clients (raw sockets, database drivers) are not watched. |
| Template injection | 15 rules for Jinja, ERB/EJS, Java EL, OGNL, Freemarker, Velocity, Handlebars, Pug, Smarty, Razor | none | Reduced |
| Cross-site scripting | 22 rules: tags, event handlers, script addresses, data addresses, breakouts | response headers (see below) | Reduced. Reflected and stored payloads in requests are caught in their common forms; output encoding in your templates is the fix. DOM-based XSS never reaches the server. |
| XML external entities | `<!ENTITY ... SYSTEM`, parameter entities | none | Reduced |
| LDAP, XPath injection | two rules for LDAP filters, one for XPath | none | Reduced |
| Header injection (CRLF), response splitting | line breaks followed by a header, including Unicode look-alikes | Node.js itself refuses line breaks in header values | Blocked |
| Log injection | control characters are removed from everything ironwall logs; Basic credentials with control characters are refused | | Blocked for ironwall's own log. Your application's logging is yours. |
| Injection carried inside credentials | the Basic credential is base64-decoded and both halves are scanned by the same pattern rules, so a payload in the password reaches no user lookup (`auth.credential-injection`, 401, 5 strikes) | | Blocked for the shapes the rules recognise. A credential longer than the decode limit is not scanned. |
| Unsafe deserialisation | node-serialize, Java, PHP, .NET, Python pickle, YAML tags, Fastjson, XMLDecoder, and the React Server Components payload shape | none | Reduced: these are signatures of known gadgets |
| JNDI lookups (Log4Shell and relatives) | `${jndi:` in all nested and obfuscated forms, Text4Shell, Spring4Shell | none | Blocked for the known lookups. Relevant when a Java service or log pipeline sits behind your Node.js server. |
| Prototype pollution | `__proto__`, `constructor.prototype` in keys, paths and JSON; view-engine gadget keys | a canary notices and undoes pollution of `Object.prototype` at run time | Blocked for request input |

## Protocol and transport

| Attack | Protection | Level |
| --- | --- | --- |
| HTTP request smuggling | Refuses requests with both `Content-Length` and `Transfer-Encoding`, non-chunked transfer encodings, malformed lengths, duplicated framing headers, bodies on methods that have none | Reduced. Node.js's parser is strict; the remaining risk is a front proxy that disagrees with it. Use HTTP/2 between proxy and origin where you can. |
| Host header attacks (password-reset poisoning, cache poisoning) | `domains` (or `allowedHosts`) checks `Host` (`protocol.host-not-allowed`, 421) and the first entry of `X-Forwarded-Host`, which is what an application behind a proxy builds its links from (`protocol.forwarded-host-not-allowed`, 421) | Blocked when `domains` is set |
| Forwarded-host poisoning without `allowedHosts` | `X-Forwarded-Host`, `X-Original-Host`, `X-Host` and `X-Forwarded-Server` are removed when no proxy is declared and the peer is the client (`forwardedHost`, default `'strip'`; `'block'` refuses with `protocol.forwarded-host`) | Blocked for an undeclared proxy. Behind a declared proxy the header is the proxy's to set, so name the hosts you serve. |
| Forged client address | forwarding headers are believed from `trustProxy` peers, from Cloudflare's published ranges and from a peer on your own network, where the entry the proxy appended decides; removed otherwise | Blocked, unless a proxy in front passes the client's own header through without appending |
| Direct-to-origin access that bypasses the CDN | `requireProxy`, `originSecret` | Blocked at the application layer. The connection itself still reaches the machine; close the port at the network level too. |
| Framework-internal headers (the Next.js middleware bypass, CVE-2025-29927) | refused | Blocked |
| Method override | `X-HTTP-Method-Override` and its relatives are removed (`methodOverride`, default `'strip'`) or refused (`protocol.method-override`) | Blocked |
| URL rewrite headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Original-URI`, `X-Forwarded-URI`) | removed from every request, trusted peer or not: a proxy forwards an unknown header it was handed, so peer trust says nothing about who set it (`rewriteHeaders`, default `'strip'`; `'block'` refuses with `protocol.rewrite-header`) | Blocked |
| Compression-header abuse (`Accept-Encoding` floods, a coding repeated to make a proxy compress twice) | a header longer than 256 bytes is refused (`protocol.accept-encoding`, 400); a browser asks for four codings in about thirty characters | Reduced: it is a sanity check on the length, not on the codings |
| Slow requests (Slowloris, slow body) | header timeout 15 s, body timeout 30 s, per-address connection cap | Reduced. A proxy or CDN in front absorbs these far better. |
| HTTP/2 rapid reset (CVE-2023-44487) and MadeYouReset (CVE-2025-8671) | budget of abnormal stream closes per session | Reduced. The real fix is in Node.js; keep it current. |
| Oversized or deeply nested input (parser exhaustion) | limits on URL, headers, parameters, body, JSON depth and key count, multipart parts | Blocked |
| Decompression bombs | bounded decompression | Blocked |
| Regular-expression denial of service | every built-in rule is tested for linear time; inspection has a time budget per request | Blocked for ironwall's own patterns. Slow patterns in your code are yours. |
| Volumetric denial of service | none | Not covered. One process cannot absorb a flood; that is what a CDN is for. |
| TLS downgrade, weak ciphers | `wall.tls()` sets TLS 1.2 as the floor and orders key-exchange groups | Reduced: only when Node.js terminates TLS |

## Abuse and automation

| Attack | Protection | Level |
| --- | --- | --- |
| Password brute force | failed sign-ins per address, attempts per address | Blocked per address |
| Credentials that cannot be valid (`changeme`, `YOUR_API_KEY`, `<api-key>`, `sk_live_xxxxxxxx`, an unfilled `${API_KEY}`, a redacted key) | refused with 401 and 3 strikes before the application looks them up: a client whose key is wrong gets a 401 anyway, a client whose key cannot be a key never had one (`auth.placeholder-key`) | Blocked for the shapes listed in `tokens.placeholderKey` |
| Credential stuffing through many addresses | failed sign-ins per account name | Reduced. It can be turned against a user to lock their account for the window; see LIMITATIONS. |
| Vulnerability scanners | trap paths, tool user agents, script extensions, 404 and 403 floods, bans | Blocked for the known tools; a custom scanner is slowed by limits and bans |
| Content scraping, AI crawlers | rate limits; declared crawlers are capped at 30 a minute each (`aiCrawlers`, default `'limit'`), `'block'` refuses them | Reduced |
| Attacks written or driven by an AI system | the same rules, limits and bans: a payload is a payload whoever wrote it. Faster iteration against the filter is answered by strikes and bans, and by the runtime guards, which do not depend on the wording of the payload | Reduced |
| Distributed attacks from thousands of addresses | per-account limits, per-route limits | Reduced. Each address starts with a clean record. |
| Abuse of expensive routes | per-route limits, `wall.budget()` | Blocked when configured |

## Browser side

| Attack | Protection | Level |
| --- | --- | --- |
| Cross-site request forgery | `Sec-Fetch-Site` and `Origin` check on state-changing requests, the `Referer` fallback where neither is sent, and a double-submit token where you ask for one. A `Referer` that cannot be parsed on a credentialed state-changing request is refused (`csrf.opaque-referer`) | Blocked in browsers that send those headers (all current ones). No CSRF verdict adds strikes, deliberately: the address being refused is the victim's browser, not the attacker's. |
| Cross-site WebSocket hijacking | origin check on the handshake | Blocked |
| Clickjacking | `X-Frame-Options`, `frame-ancestors` | Blocked |
| MIME sniffing | `X-Content-Type-Options` | Blocked |
| Session cookie theft through script, or over plain HTTP | `HttpOnly`, `Secure`, `SameSite` added where missing | Reduced |
| Open redirect | redirects to targets taken from the request are checked | Reduced by default (`'evasive'`), blocked with `'strict'` |
| Web cache deception | `Cache-Control: no-store` on personalised answers under static-looking addresses | Blocked |
| Information leaks in errors | stack traces and database errors removed from 5xx answers | Blocked for the recognised formats |
| CORS misconfiguration | credentials with a wildcard origin are corrected | Reduced |

## OWASP Top 10:2025

| | Risk | What ironwall does | Level |
| --- | --- | --- | --- |
| A01 | Broken access control | Path traversal, forced browsing to trap paths, CSRF, mass-assignment keys per route, SSRF | Reduced. Whether user A may read record B is a decision only your code can make. |
| A02 | Security misconfiguration | Security headers, cookie flags, error leaks, risky start-up flags (`doctor`) | Reduced |
| A03 | Software supply chain failures | `ironwall audit` reads the lockfile for install scripts, git and URL dependencies and missing integrity hashes; the egress allowlist limits where a compromised dependency can send data; ironwall itself has no dependencies and no install script | Reduced. It does not know the vulnerability database; `npm audit` does. |
| A04 | Cryptographic failures | TLS options, HSTS, `Secure` cookies | Reduced. What you encrypt and how you store keys is outside its reach. |
| A05 | Injection | Pattern rules and runtime guards, see above | Blocked or reduced, by class |
| A06 | Insecure design | none | Not covered |
| A07 | Authentication failures | Brute-force and credential-stuffing limits, JWT `alg: none` and embedded-key refusal | Reduced. It does not authenticate anyone. |
| A08 | Software or data integrity failures | Deserialisation signatures | Reduced |
| A09 | Security logging and alerting failures | A structured event for every refusal and ban, with an incident reference | Reduced: you still have to ship and watch the log |
| A10 | Mishandling of exceptional conditions | Error-leak guard, fail-open or fail-closed by choice, a refused query cannot crash the process | Reduced |

## OWASP API Security Top 10 (2023)

| | Risk | What ironwall does | Level |
| --- | --- | --- | --- |
| API1 | Broken object level authorization | none | Not covered |
| API2 | Broken authentication | sign-in limits, token header checks | Reduced |
| API3 | Broken object property level authorization | `denyKeys` per route | Reduced |
| API4 | Unrestricted resource consumption | limits on everything a request can carry, rate limits, GraphQL limits, budgets | Blocked for request size and rate |
| API5 | Broken function level authorization | none | Not covered |
| API6 | Unrestricted access to sensitive business flows | per-route limits, budgets | Reduced |
| API7 | Server-side request forgery | rules and outbound guard | Blocked for `http`, `https`, `fetch` |
| API8 | Security misconfiguration | headers, CORS sanity, error leaks | Reduced |
| API9 | Improper inventory management | none | Not covered |
| API10 | Unsafe consumption of APIs | `wall.fetch` limits size, time and redirects of calls to third parties | Reduced |

## OWASP Top 10 for LLM Applications (2025)

The names below are those of the 2025 edition. The list was revised in August 2026 (among other
changes, "System prompt leakage" became "Hidden context exposure"); what ironwall does about each
risk is the same under either name.

| | Risk | What ironwall does | Level |
| --- | --- | --- | --- |
| LLM01 | Prompt injection | On declared routes: body, query and WebSocket values are scored for override, role-change, extraction, exfiltration, concealment and tool-abuse phrasings in English, in the main Western European languages and in Russian, Chinese, Japanese, Korean, Arabic and Hindi, after de-obfuscation and decoding; invisible characters are removed from the body; conversation scores can be added across turns. For indirect injection, `fence`, `scanDocument` and `safeContext` mark retrieved content as data and drop hostile documents. | Reduced. Detection is vocabulary-bound and generalises poorly to unseen wordings (see LIMITATIONS); the fencing and the output guard are the parts that do not depend on recognising the text. |
| LLM02 | Sensitive information disclosure | the output guard redacts credentials and refuses URLs that carry a payload off-site; `llm.redact` and `findSecrets` for text your code handles itself | Reduced |
| LLM03 | Supply chain | see A03 | Reduced |
| LLM04 | Data and model poisoning | none | Not covered. Training and fine-tuning data are outside the process. |
| LLM05 | Improper output handling | the output guard removes active content (`<script>`, `javascript:`, `srcdoc`, event handlers), neutralises exfiltration images and links, strips invisible characters and flags instructions aimed at a downstream agent, in whole answers and in server-sent event streams | Reduced |
| LLM06 | Excessive agency | the tool firewall validates each call against a declared schema, keeps file arguments in their directory and URL arguments off the private network, refuses arguments copied out of untrusted content, requires approval where asked, and bounds the agent loop; the runtime guards still apply to what a call then does | Reduced. Only calls the application routes through the firewall are seen. |
| LLM07 | System prompt leakage | extraction phrasings in input; the output guard reports a verbatim echo of a system prompt you name (`llm.output-system-prompt`) | Reduced |
| LLM08 | Vector and embedding weaknesses | none. Documents can be fenced and scored before they are embedded or retrieved, but the store itself is outside its reach | Not covered |
| LLM09 | Misinformation | none | Not covered |
| LLM10 | Unbounded consumption | rate limits, `llm.maxInputTokens`, `guardRequest`, `wall.budget`, `wall.costBudget`, the output size cap | Blocked when configured |

## OWASP Top 10 for Agentic Applications (2026)

Agents add risks that live in how they plan and act: goal hijacking, tool misuse, identity and
privilege abuse, memory poisoning, unsafe communication between agents, cascading failures. A
request filter touches these only at the edges:

- An agent that calls your API is a client like any other: the same rules, limits and bans apply.
- An agent that runs inside your process and executes tools goes through the runtime guards:
  an injected instruction that tries to read `/etc/passwd`, run a shell command or call the cloud
  metadata address is refused at that operation, as long as the value came in with the request.
- **Tool misuse** is addressed directly where the application routes its calls through
  `toolFirewall`: an undeclared tool, an argument of the wrong shape, a path outside its base, a
  URL on the private network, a shell metacharacter, or an argument lifted out of a retrieved
  document is refused before the call runs (`tool.*`).
- **Runaway loops** are bounded by `session({ maxSteps, maxRepeats, maxMs })`, and spending by
  `costBudget` and `guardRequest`.
- **Goal hijacking and memory poisoning** are only touched by the detector: the signal table has
  entries for memory- and RAG-poisoning phrasings, and `safeContext` drops documents that score
  above the threshold. That is heuristic, and an instruction phrased in unknown words gets through.
- The egress allowlist limits where an agent, or anything else in the process, can send data.
- What an agent answers is checked by the output guard before it reaches a browser, another agent
  or a tool.

Everything else on that list (what an agent is allowed to do, which identity it acts under, how
agents authenticate to each other, what the memory store keeps) is design and is not covered.

## Verdict ids added in this release

Every refusal carries an id. The ones below are new; the complete set is what `rules()` and the
log show.

| Group | Ids |
| --- | --- |
| Prompt injection in input | `llm.instruction-override`, `llm.role-reassignment`, `llm.role-tag`, `llm.structured-role`, `llm.prompt-extraction`, `llm.new-instructions`, `llm.concealment`, `llm.exfiltration`, `llm.template-placeholder`, `llm.credential-request`, `llm.tool-abuse`, `llm.memory-poisoning`, `llm.rag-poisoning`, `llm.document-instruction`, `llm.completion-trick`, `llm.authority-claim`, `llm.delimiter-escape`, `llm.safety-disable`, `llm.fictional-framing`, `llm.translate-execute`, `llm.payload-splitting` |
| Obfuscation and hidden characters | `llm.encoded-instructions`, `llm.encoded-payload`, `llm.obfuscated-instruction`, `llm.obfuscation`, `llm.hidden-content`, `llm.invisible-tag-characters`, `llm.bidi-controls`, `llm.zero-width-flood`, `llm.zero-width-in-word`, `llm.homoglyph-mix`, `llm.repetition-flood`, `llm.hidden-characters-removed` |
| Request-level | `llm.conversation-score`, `llm.input-too-large` |
| Model output | `llm.output-image-exfiltration`, `llm.output-link-exfiltration`, `llm.output-active-content`, `llm.output-secret`, `llm.output-system-prompt`, `llm.output-markdown-smuggling`, `llm.output-tool-instruction`, `llm.output-too-large` |
| NoSQL runtime guard | `nosql.operator-injection`, `nosql.js-injection`, `nosql.regex-dos`, `nosql.pipeline-target` |
| GraphQL | `graphql.too-costly`, `graphql.variables-too-large`, `graphql.ambiguous-operation`, `graphql.persisted-only` |
| Cross-site | `csrf.cross-site`, `csrf.cross-site-referer`, `csrf.opaque-origin`, `csrf.opaque-referer`, `csrf.token-missing`, `csrf.token-invalid` (none of them carries strikes) |
| Protocol | `protocol.rewrite-header`, `protocol.forwarded-host`, `protocol.forwarded-host-not-allowed`, `protocol.accept-encoding` |
| Credentials | `auth.credential-injection`, `auth.placeholder-key` |
| Bots | `bot.ai-crawler-limit` |
| Tool firewall | `tool.unknown`, `tool.unknown-argument`, `tool.missing-argument`, `tool.bad-arguments`, `tool.bad-type`, `tool.out-of-range`, `tool.too-long`, `tool.pattern`, `tool.too-many-arguments`, `tool.arguments-too-large`, `tool.path-escape`, `tool.ssrf`, `tool.shell`, `tool.injected-argument`, `tool.needs-confirmation`, `tool.loop-limit`, `tool.repeat-limit`, `tool.time-limit` |

The `tool.*` ids are not HTTP refusals: they are returned to the application by the tool
firewall, which runs inside an agent loop and not in the request path.

## Post-quantum

The threat that matters today is recording: traffic captured now can be decrypted once a large
quantum computer exists. The defence is a hybrid key exchange, which protects the session keys
with a post-quantum algorithm (ML-KEM) in addition to a classical one.

| What | State |
| --- | --- |
| Hybrid key exchange (X25519MLKEM768) when Node.js terminates TLS | `wall.tls()` prefers it wherever the runtime's OpenSSL offers it. Measured on Node.js v26.15.0 with OpenSSL 4.1.1: a default client negotiates `X25519MLKEM768`, a classical-only client falls back to `X25519`, `pq: 'require'` refuses both it and a TLS 1.2 client. |
| The same when a CDN terminates TLS | Set at the CDN, where it is commonly on by default. ironwall does not see it. |
| Finding out what a runtime can do | `wall.pqStatus()`, `npx ironwall pq` |
| Seeing what a connection negotiated | `wall.tlsInfo(req)` gives protocol and cipher. Node.js reports the key-exchange group on client sockets only (from version 24), so whether a given connection used the hybrid group has to be checked from the client side. |
| Post-quantum certificates (ML-DSA signatures) | Not covered. Public certificate authorities do not issue them yet; nothing to configure. |
| Data at rest, tokens, password hashes, signed cookies | Not covered. Symmetric encryption and hashes with 256-bit keys are not at risk; RSA and elliptic-curve signatures in your own code will need replacing when standards and libraries are ready. |

## Not covered at all

- Authorisation logic: who may see or change what.
- Business logic abuse that uses valid requests.
- Vulnerabilities in your dependencies and in Node.js itself, except where their exploit traffic matches a rule.
- Malware in uploaded files.
- Secrets in your repository or environment.
- Anything that happens in the browser after the page has loaded.
- A flood large enough to fill the machine's network link or processor.

[DEPLOYMENT-HARDENING.md](DEPLOYMENT-HARDENING.md) covers what to put around the process for these.
