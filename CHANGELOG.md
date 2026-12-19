# Changelog

All notable changes are recorded here. Versions follow [semantic versioning](https://semver.org).
A rule that starts refusing requests it used to accept is treated as a breaking change only when
it affects the `balanced` sensitivity; `strict` and `paranoid` may gain rules in minor versions.

## 1.3.1 - 2026-12-19

### Security

Found by the review of the 1.3.0 changes, all four in code that 1.3.0 shipped. Each is driven
through the code by a test that fails without the fix.

- **A visitor whose own address was carrier-grade NAT, private or inside Cloudflare could choose
  the address ironwall counted.** The walk over `X-Forwarded-For` skipped entries that looked
  like a hop of our own, which is also what a mobile client's address looks like: the proxy
  appended `100.80.1.2`, the walk stepped over it, and the entry the client had written in front
  of it won. That address is the one bans, strikes, the blocklist and **the allowlist** are
  matched against, so naming an allowlisted address skipped every check in the package. Exactly
  one entry is believed now - the last one, which is the one the proxy appended - and nothing is
  stepped over. A CDN's edge at the end of the chain is marked infrastructure rather than
  counted as a client.
- **Padding the header switched the per-address defences off.** Over 2 KB the chain was dropped
  whole, the peer became the client, and a private peer is exempt: no rate limit, no probe
  limit, no strikes, no bans, for that request, by choice of the client. The bound is now on the
  work and not on the decision - the last 2 KB are read, which is where the proxy's entry is.
  This one also applied to a proxy named in `trustProxy`.
- **A password that reached a shell, a file path or an outbound call was written to the log.**
  The runtime guards compare every request value against the sink, credential fields included -
  which is the point, a password in a command line is an incident - but they report the text
  that matched, and this package promises a password is never logged. Credential values are now
  taken out of the detail (`[redacted]`), which still names the rule, the route and the client.
- **An unnamed local proxy let a client stamp the audit chain.** `obs.correlationId()` took
  `X-Request-Id` and `traceparent` from any peer ironwall trusted for the client address, which
  since 1.3.0 includes a reverse proxy nobody named - and such a proxy passes the client's own
  header through. It now takes them only from a proxy named in `trustProxy`, or Cloudflare.

### Changed

- `domains` expands to each name and `www.` of it, not to every subdomain. An unlisted subdomain
  can be a dangling record pointing at somebody else's service, and that name would otherwise
  reach the application's links and cache keys; `*.example.com` says "all of them" when a team
  means it.
- A `domains` entry that normalises to nothing (`https://`, `//example.com`, `:8080`) is refused
  instead of dropped, because dropping it left the setting empty and five checks off.
- An `Origin` or `Referer` that names this site is no longer evidence that the request chose an
  outbound destination: with `domains` set, an ordinary same-site form post was enough to put
  the application's calls to its own API under the forgery guard, and to refuse them wherever
  the site's own name resolves to an internal address.
- `web.corsOrigins` takes the `http://` form of each domain only outside production.

### Fixed

- **Settings the README documents were rejected by the type definitions, so a TypeScript project
  could not write what the documentation told it to.** `tsc --strict` against the published
  `index.d.ts` failed on eight of the README's own examples. `Options` was missing `preset`,
  `policyFile`, `exceptions`, `projects`, `project`, `configVersion`, `environment`,
  `dangerouslyDisable` and `secret` - the whole configuration-layer section of the options table.
  `RouteOptions` was missing `tier`, `public`, `audience` and
  `dangerouslyAllowUnverifiedAutomation`. Neither `rules` accepted `modes`, documented in two
  places as the way to move a rule without switching it off. `FsOptions` was missing `roots`,
  which is the option the runtime-guards section passes. `IronwallError` inherited `Error`'s
  constructor, so `new IronwallError('sqli.query', 'Blocked')` read the message as
  `ErrorOptions`; its real signature is `(reason, message)`. Every one of these was accepted by
  the runtime already - this was the definitions disagreeing with the code, not a change in
  behaviour. `test/types/usage.cts` now compiles each documented form, and fails without the fix.
- `wall.rules()` returns `RuleInfo[]`, a named and exported type, rather than an anonymous shape.
  The exported `Rule` is the shape you *write* a rule in for `rules.extra`, so annotating the
  result with it - the obvious guess - did not compile.
- The README's conversation example called `peek('conv-1')`, which always reports zero: the
  counter is stored under the key ironwall builds, `c:` followed by the identifier the client
  sent, or `ip:` followed by its address key. The example now uses `c:conv-1`, and the paragraph
  says that `conversations()` is `null` unless `llm.conversation` is on.
- **The test suite's timing budgets were written for one machine, so every CI run failed.** Ten
  assertions compared a wall-clock measurement with a fixed number of milliseconds tuned on the
  machine in `docs/TEST-RESULTS.md`; the tightest of them, "a megabyte of output is scanned in
  well under 30 ms", measured 23 ms there, so any slower machine was a red build. They are
  regression guards worth keeping - this is how a pattern that went quadratic is caught - so
  they now scale: `test/helpers/timing.js` measures the same kind of work (regular expressions
  over strings) once per process and `budget(ms)` multiplies by how much slower the machine is,
  never below 1. Verified on an emulated runner measured at 30x slower, where the suite failed
  five tests before and passes all 471 now. Nothing in the published package changed.

## 1.3.0 - 2026-12-18

Protection that was waiting for a line of configuration now runs without it. Three defaults
changed and one option is new; everything here is about what a firewall created with no options
does, and none of it refuses traffic an application sends to itself.

### Added

- **`domains`: the one setting ironwall cannot work out for itself.**
  `ironwall({ domains: 'example.com, www.example.com' })` - a comma-separated string, an array,
  or whole origins pasted in - is read by every check that has to know which site this is. It
  sets `allowedHosts` (each name and its subdomains, so a forged `Host` or `X-Forwarded-Host` is
  refused with 421), adds the names to `csrf.trustedOrigins` and `websocket.origins` (one site
  served under two names posts to itself and opens sockets to itself), turns `openRedirect` to
  `'strict'` with the names as `allowedRedirectHosts` (a redirect built from a request value may
  point at the site and at the hosts the team named, nowhere else), and tells the CORS check
  that an `Access-Control-Allow-Origin` naming another of your names is not a lookalike. Each of
  those can still be set on its own, and what is set explicitly wins. Until `domains` is given,
  the startup report asks for it (`web.domains`).
- **`runtime`: which runtime guards the firewall installs.** `true` by default, `false` for
  none, or `{ shell, fs, outbound }` where each entry takes the options of its `protect*` call
  or `false`.

### Behaviour that changed

- **A reverse proxy on your own network no longer switches off every per-address defence.**
  `trustProxy: 'auto'` knew Cloudflare and nobody else, so behind nginx, Caddy, Traefik, a
  container network or an internal load balancer every visitor arrived as `127.0.0.1` or a
  private address - which is exempt from rate limits, strikes and bans, because counting a proxy
  as one client would lock everybody out together. The result was an installation with no rate
  limiting, no probe-flood detection and no bans at all, which is the common deployment. A peer
  on our own network is now read as what it is: the address it forwards is the visitor's, and
  every per-address defence applies per visitor. The entry that decides is the one the proxy
  appended (the right-most address that is not another hop of ours and not Cloudflare's edge),
  so a client writing its own `X-Forwarded-For` neither dodges a ban nor puts another address in
  one. `X-Forwarded-Proto` from that peer is believed as well, so HSTS and `Secure` cookies are
  applied behind a terminating proxy. Nothing changed for a public peer: a forwarding header
  from the internet is still ignored. `X-Forwarded-Host` is still stripped unless a proxy is
  named in `trustProxy`, because an unnamed one passes the client's own through.
  A CDN other than Cloudflare in front of that proxy is the remaining gap, and the log says so.
- **The runtime guards are installed with the firewall.** `ironwall()` now wraps
  `child_process`, `fs`, `http`, `https` and global `fetch`, so a request value that reaches a
  shell, a file path or an outbound destination is checked without `protectShell()`,
  `protectFs()` and `protectOutbound()` being called by hand. Each still does nothing outside a
  request, and the checks are the same taint comparisons as before: ordinary file names, command
  arguments and public destinations are untouched. Measured cost: about 1 µs per `fs` call
  inside a request and under 1 µs per request. `runtime: false` restores the old behaviour, and
  `wall.protectDb(client)` is still called by hand because it needs the client object.
- **Declared AI crawlers are rate-limited rather than ignored.** `aiCrawlers` starts at
  `'limit'`: 30 requests a minute per crawler name and address (`bot.ai-crawler-limit`, 429).
  GPTBot, ClaudeBot, Bytespider, Google-Extended and the rest read the site at a pace a person
  could keep up with; search crawlers such as Googlebot are not on the list and are not touched.
  `aiCrawlers: 'allow'` is the old behaviour.
- **A health check is no longer refused by the host list.** A request that did not come through
  a proxy, from a peer on our own network, naming an address or `localhost` in its `Host`, is
  the load balancer or the kubelet dialling this process; it passes `allowedHosts` instead of
  being answered with 421. The same `Host` through a proxy is still refused.

## 1.2.0 - 2026-12-18

A correctness release. Every item is a guard that was documented, tested and shipped, but that did
not run - or ran where it was only meant to watch. Nothing here is a new protection: it is the
protection the README already described, reaching requests for the first time. Two of them change
what a default installation accepts, and both are listed under **Behaviour that changed**.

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

### Added

- `uploads.scanContent` (on), `uploads.scanBytes` (`'32kb'`), `uploads.maxScannedFiles` (4),
  `uploads.maxArchiveEntries` and `uploads.archiveBombRatio` tune the file-content inspection that
  this release connects. Set `uploads.scanContent: false` to keep 1.1.0's name-only judgement.

### Behaviour that changed

- Uploads are judged by their bytes, not only by their name and declared type. An image carrying
  PHP, an SVG carrying `<script>`, a PDF with a launch action and an archive that unpacks outside
  its folder are refused where 1.1.0 accepted them. Bytes that are merely not the format the name
  claims are recorded (`upload.type-mismatch`), never refused.
- `web.corsSubdomains` defaults to off. An application that relied on sibling subdomains being
  allowed automatically must now name them in `web.corsOrigins`.

## 1.1.0 - 2026-12-18

A security release. Every item below was found by auditing this package against the threat model
it is written for, reproduced against the code, and fixed. A firewall that can be hung, bypassed
or made to ban the people it protects is worse than no firewall, because the team believes they
are covered; the denial-of-service and bypass entries are therefore treated as the serious ones.

Upgrade without reading further if you are on 1.0.0. Three changes can be felt, and they are
listed under **Behaviour that changed** at the end.

### Denial of service

- **A 163-byte `Content-Type` header could hang the process.** The `multipart/form-data`
  parameter grammar was a repeated group of optional-whitespace parts, which a regular-expression
  engine explores exponentially: 163 characters took eleven seconds of CPU, and a kilobyte never
  returned. The header is now parsed in one left-to-right pass with no backtracking, accepting
  exactly the same headers as before (`lib/multipart.js`).
- **A rule could be driven quadratic by a character that is both a match start and filler.**
  `crlf.unicode-fold` used `\s*` after a class of non-Latin-1 characters; U+2028, U+2029 and
  U+1680 are both, and they survive normalisation. A JSON key of `"location:" + "\u2028" * 32000`
  cost 700 ms per 32 kB window (`lib/rules/web.js`).
- **Three key/value parsers scanned the whole value once per pair.** The search for `=` was not
  bounded by the pair it belonged to, so a body of `a&a&a&…` cost `params × body length`: about
  1 kB gzipped expanded to 1 MB and 5·10⁸ character scans on the event loop. Same shape in the
  cookie header parser and in the request-cookie map (`lib/body.js`, `lib/guard.js`,
  `lib/core/request.js`).
- **Nine more patterns were quadratic on a long run.** Every `X+$` anchored at the end of a long
  string restarts the run at each position; they are now single backward passes (`trimEnd`,
  `trimEndToAlnum` in `lib/util.js`), and the number pattern in the SQL guard no longer has two
  overlapping digit runs. Four patterns in the model-output and secret scanners (`url(`,
  `<https://`, JWT, PEM blocks) accepted the character that starts the next match as filler;
  a 1 MiB `url(` flood went from 990 ms to 2.4 ms and a `-eyJ` flood from 975 ms to 1 ms.
- **`limits.inspectMs` was never armed outside one inspector.** The scanner's time budget was set
  only in `inspectBuffer`, so the whole head path and the whole multipart path ran with no
  cut-off: 25 MB of text through full normalisation and the rule set, synchronously. The budget is
  now armed where the request context is created and re-armed per multipart chunk.
- **A stale deadline silently truncated later scans.** Two early returns in `inspectBuffer` left
  `engine.deadline` set and in the past for the rest of the process, after which every value over
  32 768 characters was abandoned at its first window with nothing reported.
- **A refused HTTP/2 request whose body was still arriving was never torn down.** The linger-and-
  close that stops an endless upload was restricted to HTTP/1, so on HTTP/2 the client could keep
  streaming into a request that had already been answered. The stream is now cancelled, not the
  connection, because the connection carries other requests.
- **Unbounded work and memory.** `StreamGuard` retained model-stream events that carried no text
  until the stream ended; the SQL guard rebuilt and re-tokenised the whole query per occurrence
  (about 320 MB of transient strings for a 400 kB bulk insert); GraphQL variables expanded an
  entire array onto the work list before the size limit was read; the privilege-field scan and
  `looksGraphql` recursed on nested arrays with no depth cap, which a 12 000-deep body turned
  into a stack overflow and, with `failOpen`, a skipped check.

### Bypasses

- **A rule in `learn` or `off` state ended the whole head inspection.** The first finding returned
  from `_inspectHead` whether or not it refused the request, so everything after it was skipped -
  cookie scanning, the JWT and Basic-auth scans, **CSRF**, and GraphQL-over-GET. With any rule
  tuned down to `learn`, a cross-site POST carrying that rule's trigger in a header of the
  attacker's choosing reached the application with CSRF never consulted.
- **Model output was analysed before invisible characters were removed, and sanitised after.**
  `<\u200bimg src=x onerror=alert(1)>` produced no active-content finding and
  `sanitizeOutput` returned `<img src=x onerror=alert(1)>` - the strip reassembled what the scan
  had not seen. Analysis now runs on the normalised text.
- **One U+1F3F4 hid any number of tag characters.** The subdivision-flag carve-out accepted an
  unbounded run of any tag character, so a flag-prefixed payload of 76 hidden characters produced
  no finding and survived `sanitizeInput` byte-identical. The pattern now matches what a real flag
  is: one to six region characters and a terminator.
- **A document too large to scan was reported safe.** `scanDocument` ignored `truncated`, so up to
  1 MiB of unscanned text reached the model through `safeContext`.
- **`spawn('/bin/sh', ['-c', …])` was never checked for command injection.** Shell analysis was
  gated on `options.shell`; naming the shell as the program is the other half of the idiom. `sh`,
  `bash`, `zsh`, `ksh`, `dash`, `ash`, `csh`, `tcsh`, `fish`, `busybox`, `cmd`, `powershell` and
  `pwsh` are now recognised wherever the command flag appears in the argument list.
- **The fetch SSRF guard resolved the name, approved it, and let `fetch` resolve it again.** A
  name with a short TTL that alternates between a public address and `169.254.169.254` passed the
  check and reached the cloud metadata service. The connection now goes to exactly the address
  that was checked, with the host name kept for SNI and certificate validation.
- **An upload could hide past the inspection window.** An SVG padded past `headBytes` with a
  comment was cleared as inert. Markup larger than the window is now refused.
- **A `post` filter gave up on the first match.** Four rules re-examine their match; a benign
  decoy earlier in the value disabled the rule for the whole value. They now keep looking.
- **`%U003C` was detected and then not decoded** - the pattern was case-sensitive while the test
  for it was not, so `%U003Cscript%U003E` passed through unchanged.
- **The path guard skipped any value over 4 096 characters**, and `./` costs an attacker nothing.
- **Numeric boolean injection** missed `1||2>1`, `1&&2>1`, `1 or(2)>1` and `between` forms.
- **A command name written in pieces defeated every `cmdi.*` rule.** `; c""url http://…`,
  `; c'u'rl …`, `; \c\u\r\l …` and a backslash-newline inside the name all start the same
  program, and none of them contains the string the rules look for. Values are now read a second
  time with the quoting that splits a shell word closed up - the shell's equivalent of the
  reading that already handles `UNI/**/ON` - and only when the value also carries a shell
  separator, so an ordinary value costs nothing. All five forms now score what the plain form
  scores.
- **A route escaped its organisation policy by naming one extra method.** An organisation route
  governed a project route only when the project's methods were a subset of its own, so
  `GET,POST /admin` inherited nothing from `POST /admin` and its `tier` was not compared at all.
  Overlap now decides, and `tier` is compared against the deployment default when no
  organisation route covers the route.
- **A value still decoding after four rounds was indistinguishable from an ordinary one.**
  `%2525252525253c` leaves `%253c` where the rules can see it and `<` where a consumer that
  keeps decoding can. There is now a flag for it and a rule, `enc.still-encoded`, scored 2 -
  evidence rather than a verdict, because an application that double-escapes its own output by
  mistake produces the same thing. The rule set is 200 rules; 170 at `balanced`, 178 at `strict`.
- **64 kB of padding hid a NoSQL operator.** The check for "did this operator name arrive with
  the request" searched the request values joined into one capped string, and values indexed
  after the cap were simply not in it. It is now a set of the `$name` tokens found in every
  value, which leaves nothing out and makes each lookup a membership test instead of a scan.
- **Two configuration holes.** `limits: false` left every bound `undefined`, which switched off the
  body size limit, the JSON depth limit, the parameter count and the inspection budget at once; it
  is now refused. A route that listed every configured method escaped the production guard that
  refuses a setting leaving the whole application uninspected. Per-route and conversation numeric
  options were not type-checked, so `threshold: '1e9'` silently disabled a guard on that route.

### Attribution and abuse counting

- **Quotas and abuse counters were keyed on values the client chooses.** API quotas keyed on the
  `Authorization` header alone, and credential-stuffing, sign-up and campaign counters keyed on a
  hash of `User-Agent` and friends: one extra byte per request gave every attempt a fresh bucket,
  so the thresholds were never reached. The address is now part of the key.
- **An attacker-chosen `User-Agent` could switch off limiting and banning** for a request from any
  address classified as infrastructure, and the report then advised allowlisting that address.
- **A passed challenge was an unlimited free pass** for the whole rule family for ten minutes, per
  address, and did not escalate.
- **Learning could be poisoned remotely.** A rule in `guard` state could be demoted to `learn`
  permanently by three anonymous clients, because "this client looks legitimate" needed only one
  earlier request that got a 200.
- **The learning store was unauthenticated without a configured secret**, so anything able to
  write into `.ironwall/` could demote rules.
- **A third party could get a visitor banned.** A verdict decided by the *response* - an open
  redirect - struck the sender, and the taint test matched the literal `https`, which appears in
  every absolute `Location`. An image tag on any page banned its visitors from the protected site.
  Response-side verdicts no longer strike, and the taint test needs a meaningful candidate.
- **CGNAT addresses (`100.64.0.0/10`) were exempt** from rate limits, strikes, bans and the
  connection cap. They carry real clients; they are no longer treated as infrastructure.
- **The audit record's correlation id was whatever the client sent.** These records are
  hash-chained so that an operator can rely on them, and an id taken from `X-Request-Id` let a
  client stamp every record of theirs with one value, or with somebody else's. An inbound id is
  now believed only from a proxy named in `trustProxy`, which is the only place it means
  anything; otherwise one is minted.

### Correctness of the safe APIs

- **`safe.shellArg(value, 'win32')` produced a command injection.** It quoted for the program's own
  argument parser, which escapes a quote with a backslash - but `cmd.exe` reads the line first and
  knows no backslash escape, so `x"&calc.exe` closed the quoting and ran `calc.exe`. The argument
  is now quoted for both readers in turn.
- **Credentials were written to the log in cleartext** whenever the value held a character the
  redaction pattern excluded: `password=a#bcdefgh`, a password with a space, a JSON value with a
  backslash, a value over 400 characters, and credentials in a URL authority were all missed
  entirely, because a pattern that does not match leaves the text untouched.
- **`redact()` put the match offset into the output** for assigned secrets, replacing the closing
  quote with digits and producing invalid JSON on the enforcing response path; the placeholder
  suppression next to it had never run. Unquoted assignments (`API_KEY=…`, `password: …`) were not
  detected at all.
- **A request path could repaint an operator's terminal.** `ironwall decisions` printed stored
  route names without stripping escape sequences.
- **Lookup tables that an attacker or caller can name** no longer carry `Object.prototype`:
  `costOf({ model: '__proto__' })` reported a known price of `NaN` and charged nothing against the
  spend limit, and an unknown SQL dialect named `constructor` skipped its own guard.
- Non-global patterns were used to strip: the second bidirectional-control character survived
  `safeName()`, and all but the first escape survived an error message.
- A streamed 5xx body was buffered whole before its size was checked; the leak guard now reads a
  bounded prefix.
- `safe.run()` refused `windowsVerbatimArguments: true` but not any other truthy value, which Node
  coerces the same way.
- The CORS layer completed a credentialed cross-origin read the application had withheld, and
  treated every tenant of a shared host (`*.vercel.app`, `*.github.io`, `*.pages.dev`) as its own
  subdomain. It also dropped every `Vary` value after the first, which a shared cache in front
  turns into one user's response served to another.
- The `TE: chunked` smuggling check was skipped, not bounded, for values over 200 characters.
- The CSRF double-submit token was bound to nothing, so a token fetched by anyone verified for
  anyone; it is now bound to the credential the request carries. `Origin` comparison ignored the
  scheme. Cookie attributes past the 24th were invisible to the prefix check.
- The file guard did not wrap `realpath`, `glob`, `mkdtemp` or `statfs`; the shell guard did not
  wrap `fork`.
- TLS connections had no handshake timeout, leaving Node's 120 seconds.

### Packaging

- The learned model ships as `lib/llm/model.json`, a readable table of numbers, instead of a
  130 kB single-line JavaScript file holding a base64 blob. Nothing about the model changed; it is
  the same weights, written so that a person and a supply-chain scanner can both read them.
- `npm run prepublishOnly` now refuses to publish source that reads as generated: a line over
  4 000 characters, an average line over 200, or an encoded blob.

### Behaviour that changed

- `limits: false` throws at start-up instead of silently removing every limit. Raise the
  individual limits instead.
- `routes[i].rateLimit.max` and the per-route and conversation `threshold`/`maxStrings`/`maxKeys`
  options are type-checked; a string or a negative number now throws instead of being ignored.
- CSRF tokens issued by 1.0.0 do not verify under 1.1.0, because they are now bound to the
  session. Forms reload and reissue; nothing needs to be done.
- An SVG or HTML upload larger than `uploads.headBytes` is refused rather than accepted.
- Clients in `100.64.0.0/10` are now rate-limited and bannable like any other.
- A project route whose methods overlap an organisation route now inherits from it and is
  compared against it. A configuration that relied on adding a method to escape a policy will
  now be refused at start-up, which is the point.
- `X-Request-Id` from an untrusted peer no longer becomes the record's `correlationId`. Set
  `trustProxy` to your proxy's ranges to keep end-to-end correlation.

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
