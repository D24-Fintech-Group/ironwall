# Configuration

```js
const ironwall = require('ironwall');
const wall = ironwall({ /* options */ });
```

Every option has a default, so `ironwall()` works. An unknown option name throws at start-up:
a misspelt security setting that is silently ignored is worse than a crash.

Durations are milliseconds or strings such as `'500ms'`, `'10s'`, `'5m'`, `'1h'`, `'7d'`.
Sizes are bytes or strings such as `'100kb'`, `'1mb'`.

A path pattern is a string, a regular expression, a function `(path) => boolean`, or an array of
those. A string matches that path and everything below it: `'/admin'` matches `/admin` and
`/admin/users`, not `/administrator`. A trailing `*` makes it a plain prefix. Strings are compared
without regard to case.

A section that takes an object also takes `false` to switch the feature off.

## Contents

- [Mode and sensitivity](#mode-and-sensitivity)
- [States, tiers and risk](#states-tiers-and-risk)
- [Protection modules](#protection-modules)
- [Who is the client](#who-is-the-client)
- [Routes](#routes)
- [Limits](#limits)
- [Protocol](#protocol)
- [Rules](#rules)
- [Rate limits](#rate-limits)
- [Bans](#bans)
- [Scanners and bots](#scanners-and-bots)
- [Cross-site request forgery](#cross-site-request-forgery)
- [Response headers and cookies](#response-headers-and-cookies)
- [Response checks](#response-checks)
- [GraphQL](#graphql)
- [Language-model routes](#language-model-routes)
- [Uploads](#uploads)
- [WebSocket](#websocket)
- [Server](#server)
- [The refusal](#the-refusal)
- [Logging and failure behaviour](#logging-and-failure-behaviour)
- [Runtime guard options](#runtime-guard-options)

## Mode and sensitivity

| Option | Default | Values |
| --- | --- | --- |
| `mode` | `'block'` | `'block'` refuses and logs. `'monitor'` logs what would have been refused and lets everything through, including blocklisted addresses and requests that bypass the proxy. `'off'` does nothing. |
| `sensitivity` | `'strict'` | `'balanced'`, `'strict'`, `'paranoid'` |

How sensitivity works: every rule that matches a value adds its score (1 to 5). A value is
refused when its score reaches the threshold, and a request is refused when the scores of all
its values together reach twice the threshold.

| Sensitivity | Threshold per value | Rules loaded |
| --- | --- | --- |
| `balanced` | 5 | 135 |
| `strict` | 4 | 141 |
| `paranoid` | 3 | 163 |

`paranoid` loads 22 rules that no other level does; they look for weaker evidence and are the
reason it needs tuning.

Both settings can be overridden per route.

## States, tiers and risk

Every rule is in one of four states. A module declares how sure its rule is (`confirmed`,
`strong` or `app`) and the policy turns that into the state: confirmed refuses, strong guards,
and anything that needs knowledge of the application only learns.

| State | What happens to the request |
| --- | --- |
| `block` | refused with the configured status |
| `guard` | answered 429 with a `Retry-After`; after the wait the same client gets a handful of passes, then waits twice as long, or `stepUp` decides |
| `learn` | recorded and reported; the request goes on |
| `off` | the rule does not run |

| Option | Default | Meaning |
| --- | --- | --- |
| `rules.modes` | `{}` | `{ 'api.page-size': 'learn', 'sqli.': 'block' }`. A rule id, or a family ending in `.`. Also `detect`/`monitor`/`report` for learn, `challenge` for guard, `on`/`enforce` for block. |
| `defaultTier` | `'sensitive'` | Tier of a route no `routes` entry names: `public`, `authenticated`, `sensitive`, `critical`. |
| `score.thresholds` | see below | Risk at which a client is checked and at which it is refused, per tier. |
| `stepUp` | `null` | `(req, res, finding) => true \| false \| undefined`. `true`: the user proved themselves and the request goes on. `false`: your code answered the request. `undefined`: the firewall makes the client wait. |
| `identify` | `null` | `(req) => ({ user, tenant, plan, verified, staff, since }) \| null`. Limits, budgets and extraction counters are then kept per account instead of per address. |
| `underAttack` | `false` | Treat every `guard` rule as `block` while an attack is under way. |
| `strict` | `false` | Turn the open decisions into hard requirements, for a deployment that has closed them. |

Default thresholds, as risk out of 100:

| Tier | Guard at | Block at |
| --- | --- | --- |
| `public` | 70 | 95 |
| `authenticated` | 60 | 90 |
| `sensitive` | 50 | 85 |
| `critical` | 30 | 60 |

A finding that cannot decide a request on its own becomes a signal with a weight. Independent
signals combine as `100 - (100 - risk) * (1 - weight / 100)`, and a signal from a rule that is
only learning counts for at most 20.

```js
const wall = ironwall({
  defaultTier: 'authenticated',
  routes: [{ path: '/v1/withdrawals', tier: 'critical' }],
  score: { thresholds: { critical: { guard: 20, block: 50 } } },
  identify: (req) => req.user && { user: req.user.id, plan: req.user.plan },
  stepUp: (req, res, finding) => (finding.tier === 'critical' ? askForPasskey(req, res) : undefined)
});
wall.policy.state('sqli.union-select');                  // 'block'
wall.policy.move('web.csp-weak', 'off', 'own policy');   // configuration still wins
wall.policy.monitorOnly(Date.now() + 15 * 60_000);       // everything only reports for 15 minutes
```

## Protection modules

Each module is an option of its own name. `false` leaves it out entirely; an object configures
it. Every module is on by default and every rule inside starts in the state above.

| Module | What it protects | Page |
| --- | --- | --- |
| `real` | real users, free-text fields, credentials, known automation | [docs/MODULES.md#real](MODULES.md#real) |
| `auth` | sign-in, sessions, tokens, sign-up | [docs/MODULES.md#auth](MODULES.md#auth) |
| `web` | response headers, cookies, CORS, caching, HTTP envelope | [docs/MODULES.md#web](MODULES.md#web) |
| `api` | request shapes, paging, batching, GraphQL | [docs/MODULES.md#api](MODULES.md#api) |
| `agentguard` | automated attackers, decoys, extraction, agent sessions | [docs/MODULES.md#agentguard](MODULES.md#agentguard) |
| `learn` | watch first, enforce later | [docs/MODULES.md#learn](MODULES.md#learn) |
| `obs` | counters, decision log, incidents, audit chain | [docs/MODULES.md#obs](MODULES.md#obs) |
| `reporting` | coverage score and the per-route table | [docs/MODULES.md#reporting](MODULES.md#reporting) |

```js
ironwall({
  web: false,                                   // not this one
  api: { maxPageSize: 200 },                    // this one, with a setting
  learn: { persist: false }                     // nothing written to disk
});
```

## Who is the client

| Option | Default | Meaning |
| --- | --- | --- |
| `trustProxy` | `'auto'` | Whose forwarding headers are believed. `'auto'`: Cloudflare's published address ranges, whose `CF-Connecting-IP` is the client, and a peer on your own network (loopback, a private range, a container network), which is a reverse proxy rather than a visitor — its `X-Forwarded-For` or `X-Real-IP` is the client. Nobody else's header is believed. `false`: nobody at all; the client is always the peer of the TCP connection. `true`: any peer (only when the server cannot be reached directly). `'cloudflare'`, `'loopback'`, `'private'`, or a list of addresses and CIDR ranges: exactly those. |
| `privateAddresses` | `'exempt'` | What to do with client addresses that are private or loopback. `'exempt'`: they are not rate-limited, struck, banned or capped in connections, because such an address is normally a proxy, a load balancer or an internal service, and counting it would hit everybody behind it at once. `'limit'`: treat them like any client (an intranet application whose users really have private addresses). Inspection of the requests is the same either way. |
| `clientIpHeader` | `'cf-connecting-ip'` with `trustProxy: 'cloudflare'`, otherwise `'x-forwarded-for'` | The header that carries the client address. Read only on connections from a trusted proxy. For `X-Forwarded-For`, the right-most address that is not itself a trusted proxy is used. |
| `requireProxy` | `false` | Refuse requests that did not arrive through a trusted proxy (`origin.not-via-proxy`). Needs `trustProxy` set to ranges. Connections from the machine itself (loopback) stay allowed, so that local health checks keep working. |
| `originSecret` | none | `{ header, value }`: a header only your proxy adds. Requests without the exact value are refused (`origin.secret-mismatch`). The value must be at least 16 characters; it is compared in constant time, and the header is removed before your application sees the request. |
| `allowedHosts` | the `domains` list and `www.` of each, otherwise any | Host names this server answers for: `['example.com', '*.example.com']`. Other `Host` values are refused (421, `protocol.host-not-allowed`), and so is an `X-Forwarded-Host` naming a name that is not on the list, which stops host-header poisoning of password-reset links and caches. A request from your own network that did not come through a proxy and names an address or `localhost` in its `Host` is a health check and is let through. Setting this replaces what `domains` derives. |
| `allowlist` | `[]` | Addresses and ranges that are never inspected, limited or banned (monitoring, your office). |
| `blocklist` | `[]` | Addresses and ranges that are always refused. |

Examples:

```js
ironwall({ trustProxy: 'cloudflare', requireProxy: true });                 // Cloudflare in front
ironwall({ trustProxy: 'loopback' });                                       // nginx or Caddy on the same machine
ironwall({ trustProxy: ['10.0.0.0/8'], clientIpHeader: 'x-forwarded-for' }); // a load balancer in a private network
ironwall({ trustProxy: ['151.101.0.0/16'], clientIpHeader: 'fastly-client-ip' });
```

Getting this wrong has consequences in both directions. Trusting too much lets a client choose its
own address and escape limits and bans. Trusting too little makes every user look like the proxy.
The default believes exactly the two peers that cannot be an internet client pretending to be a
proxy: Cloudflare's published ranges, and an address on your own network. A CDN or load balancer
is the case the defaults cannot help with: until its ranges are named in `trustProxy` its edge is
what the forwarded header ends with, which is not one visitor, so it is treated as infrastructure
and left out of the per-address limits entirely. ironwall logs that once.
`wall.info(req)` shows the address ironwall resolved.

Behind a local proxy the client is the entry `X-Forwarded-For` ends with, because that is the one
the proxy appended; everything a client wrote itself sits to the left of it and decides nothing.
Exactly one entry is believed and none is stepped over, so forging the header neither dodges a
ban, nor puts another address in one, nor borrows an allowlisted one - including for a visitor
whose own address is carrier-grade NAT, a private range, or inside a CDN. Two cases are worth
knowing:

- A proxy that passes the client's `X-Forwarded-For` through without appending to it hands the
  client its own address. nginx's `$proxy_add_x_forwarded_for` and `$remote_addr` recipes, Caddy,
  Traefik and the Kubernetes ingress all append or replace; a bare `proxy_pass` with no
  `proxy_set_header` does not. Use `trustProxy: false` if nothing in front of the server sets it.
- A CDN in front of that proxy adds a hop ironwall cannot name, and the address closest to the
  server is then the CDN's edge rather than the visitor. Cloudflare's ranges are recognised and
  the edge is marked infrastructure - not limited, not banned, not counted as a client - and
  ironwall says so once in the log. Name the CDN's ranges in `trustProxy` to get per-visitor
  limits back.

## The names this application answers to

```js
ironwall({ domains: 'example.com, www.example.com, *.tenants.example.com' });
ironwall({ domains: ['example.com', 'api.example.com'] });                     // the same, as a list
```

`domains` is the one thing ironwall cannot work out for itself. Every check that has to know
which site this is reads it, so it is given once. A whole origin may be pasted in
(`https://app.example.com/`); the scheme, port and path are dropped.

| What it sets | Effect | Overridden by |
| --- | --- | --- |
| `allowedHosts` | each name and `www.` of it; any other `Host` or `X-Forwarded-Host` is refused with 421. Write `*.example.com` yourself for every subdomain: an unlisted one may be a dangling record pointing at somebody else's service | `allowedHosts` |
| `csrf.trustedOrigins` | a form post or `fetch` from another of your own names is same-site, not cross-site | adds to `csrf.trustedOrigins` |
| `websocket.origins` | a socket opened from another of your own names is accepted | `websocket.origins` |
| `openRedirect` | becomes `'strict'`: a redirect built from a request value may point at your names and at `allowedRedirectHosts`, nowhere else | `openRedirect` |
| `allowedRedirectHosts` | your names are redirect targets; add partners, payment and sign-in providers here | adds to `allowedRedirectHosts` |
| `web.corsOrigins` | an `Access-Control-Allow-Origin` naming another of your names is left alone instead of being stripped as a lookalike | adds to `web.corsOrigins` |

Without it those checks fall back to the request's own `Host`, which still tells cross-origin
from same-origin but cannot tell a forged `Host` from a real one. `npx ironwall report` lists it
as an open decision until it is set.

## Routes

```js
ironwall({
  skip: ['/health', '/metrics'],
  routes: [
    { path: '/admin', sensitivity: 'paranoid' },
    { path: '/api/upload', limits: { upload: '200mb' } },
    { path: /^\/api\/v\d+\/search/, methods: ['GET'], rules: { disable: ['sqli.select-from'] } }
  ]
});
```

The first matching route wins. Options of a route:

| Option | Meaning |
| --- | --- |
| `path` | Required. A path pattern. |
| `methods` | Apply only to these methods. |
| `mode` | `'block'`, `'monitor'` or `'off'` for this route. |
| `sensitivity` | Threshold for this route. A route cannot load rules that the global sensitivity left out: with global `'balanced'`, a `'paranoid'` route uses the balanced rule set with the paranoid threshold. |
| `skip` | `true`: the same as `mode: 'off'`. |
| `rules.disable` | Rule ids or categories that do not apply here: `['xss']`, `['sqli.select-from']`. |
| `allowHtml` | `true`: accept HTML markup in values (rich-text editors). Script, event handlers and `javascript:` addresses are still refused. |
| `rateLimit` | `{ window, max }` for this route, in addition to the global limit; `false` exempts the route from the global limit. |
| `limits` | `{ body, upload }` for this route. |
| `denyKeys` | Body keys this route never accepts, such as `['role', 'isAdmin']` (mass assignment). |
| `csrf` | `false` exempts the route from the cross-site check. |
| `llm` | `true`, `false`, or any of the keys of the global `llm` section: treat this route as one that feeds a language model. See [Language-model routes](#language-model-routes). |
| `graphql` | `true` or limits: treat bodies as GraphQL. |

Skipped routes and routes in mode `'off'` are still subject to the protocol checks, the blocklist
and bans. `skip` (top level) takes a path pattern and is the short form for health checks and metrics.

## Limits

`limits: { ... }`

| Option | Default | Meaning |
| --- | --- | --- |
| `url` | `4096` | Longest request target (path and query), in characters. |
| `pathSegments` | `64` | Most path segments. |
| `headers` | `100` | Most header lines. |
| `headerValue` | `8192` | Longest single header value. |
| `cookies` | `100` | Most cookies. |
| `params` | `500` | Most query or form parameters. |
| `body` | `'1mb'` | Largest body that is inspected as text (JSON, forms, XML, plain text). Larger ones are refused. |
| `upload` | `'25mb'` | Largest upload (multipart or binary). |
| `field` | `'256kb'` | Largest single text field in a multipart body. |
| `jsonDepth` | `32` | Deepest JSON nesting. |
| `jsonKeys` | `10000` | Most keys and array elements in one JSON body. |
| `multipartParts` | `200` | Most parts in a multipart body. |
| `files` | `20` | Most files in one upload. |
| `fieldNameLength` | `200` | Longest parameter name. |
| `fieldNesting` | `5` | Deepest `a[b][c]` nesting in a parameter name. |
| `arrayIndex` | `1000` | Highest `a[999]` index in a parameter name. |
| `rangeParts` | `5` | Most ranges in a `Range` header. |
| `inspectMs` | `250` | Time budget for inspecting one body. A body that exhausts it is refused. |
| `bodyTimeout` | `'30s'` | How long a body that is being held for inspection may take to arrive. |

## Protocol

| Option | Default | Meaning |
| --- | --- | --- |
| `methods` | `GET HEAD POST PUT PATCH DELETE OPTIONS` | Other methods are answered with 405. |
| `allowGetBody` | `false` with `strict` and `paranoid`, `true` with `balanced` | Whether a GET request may carry a body. HEAD, OPTIONS and TRACE requests never may. |
| `methodOverride` | `'strip'` | What to do with `X-HTTP-Method-Override` and its variants: `'strip'` removes the header, `'block'` refuses the request, `'allow'` leaves it. |
| `rewriteHeaders` | `'strip'` | What to do with `X-Original-URL`, `X-Rewrite-URL`, `X-Original-URI` and `X-Forwarded-URI`. No Node application routes on them, and a proxy passes them through, so they are removed from every request, not only from untrusted peers. `'block'` refuses instead (`protocol.rewrite-header`). |
| `forwardedHost` | `'strip'` | What to do with `X-Forwarded-Host` and friends when no proxy is declared in `trustProxy` and the peer is therefore the client. `'block'` refuses (`protocol.forwarded-host`). A declared proxy's own forwarding headers are untouched; they are checked against `allowedHosts` instead (`protocol.forwarded-host-not-allowed`). |
| `charsets` | UTF-8, ASCII, Latin-1 | Accepted `charset` values of text bodies. Others are refused: a body in a character set the inspector cannot read would pass unread. |
| `contentEncodings` | `gzip`, `deflate`, `br`, `zstd`, `identity` | Accepted `Content-Encoding` values of request bodies. Compressed text bodies are decompressed for inspection, with a bound against decompression bombs. |
| `inspectHeaders` | `true` | Run the rules over header values. Two things are left out because they are ordinary: an `Accept` header made only of media types is not scored, and `Referer` and `Origin` are not judged by the rules that look for private addresses (they are judged by all others). |
| `emptyUserAgent` | `'allow'` | `'block'` refuses requests without a `User-Agent`. |
| `jwt` | `true` | Refuse bearer tokens whose header says `alg: none` or carries its own key (`jwk`, `jku`, `x5u`). The signature is not verified; that is your library's job. |

Always on: a request with both `Content-Length` and `Transfer-Encoding`, a `Transfer-Encoding`
other than `chunked`, a malformed `Content-Length`, duplicated single-value headers (`Host`,
`Content-Length`, `Content-Type`, `Authorization` and others), null bytes and overlong UTF-8 in
the path, backslashes and `..` segments in the path, absolute-form request targets, an invalid or
missing `Host`, control characters in Basic credentials, and headers that frameworks use
internally and must never accept from outside (such as `x-middleware-subrequest`). URL-rewrite
headers (`X-Original-URL`, `X-Rewrite-URL`) are removed unless they come from a trusted proxy, and
so are forwarding headers once `trustProxy` names the proxy ranges.

## Rules

```js
ironwall({
  rules: {
    disable: ['xss.html-tag', 'ssti'],        // ids or whole categories
    extra: [{
      id: 'custom.internal-token',
      s: 5,                                    // score 1 to 5
      l: 1,                                    // lowest sensitivity that loads it: 1 balanced, 2 strict, 3 paranoid
      lits: ['itk_'],                          // lower-case literals; the pattern only runs on values containing one
      re: /\bitk_[a-z0-9]{32}\b/,              // no g or y flag; must not backtrack super-linearly
      d: 'internal token in a request'
    }]
  }
});
```

`npx ironwall rules` lists the built-in rules; `npx ironwall check '<value>'` shows which rules a
value triggers; `npx ironwall scan '<text>' [--threshold 6] [--json]` does the same for the
prompt-injection signals and exits 1 when the text reaches the threshold.

Categories: `sqli`, `nosql`, `xss`, `cmdi`, `code`, `trav`, `lfi`, `ssrf`, `ssti`,
`xxe`, `ldap`, `xpath`, `crlf`, `deser`, `jndi`, `proto`, `enc`.

## Rate limits

`rateLimit: { window: '1m', max: 300 }` is the global limit per client address. Exceeding it is
answered with 429 and a `Retry-After` header.

`authLimit` protects login-like routes:

| Option | Default | Meaning |
| --- | --- | --- |
| `paths` | paths containing `login`, `signin`, `signup`, `register`, `auth`, `token`, `oauth`, `session`, `password`, `forgot`, `reset`, `otp`, `2fa`, `mfa`, `verify` | Which routes count as authentication. |
| `window` | `'5m'` | Counting window. |
| `attempts` | `60` | Requests to these routes per address per window, successful or not. |
| `max` | `10` | Failed sign-ins per address per window. |
| `failureStatuses` | `[401, 403]` | Response statuses that count as a failed sign-in. |
| `accountFields` | `username`, `email`, `login`, `user`, `phone`, `identifier` | Body fields that name the account. |
| `accountMax` | `20` | Failed sign-ins per account per window, from any number of addresses (credential stuffing through many addresses). `0` turns it off. |

If your login answers 200 with an error in the body, ironwall cannot see the failure. Tell it:
`wall.recordAuthFailure(req, username)`.

`probeLimit: { window: '1m', notFound: 40, denied: 30, strikes: 5 }` counts 404 answers and
401/403 answers per address. A client that collects that many is enumerating; it gets `strikes`
strike points each time the limit is crossed.

Per-route limits are set in `routes`. For limits of your own (per user, per API key, per model call):

```js
const exports = wall.budget('exports', { limit: 5, window: '1h' });
const r = exports.consume(userId);            // { allowed, count, remaining, resetMs }
```

## Bans

`ban: { ... }`

| Option | Default | Meaning |
| --- | --- | --- |
| `strikeLimit` | `10` | Strike points at which an address is banned. |
| `halfLife` | `'10m'` | Strike points halve in this time. |
| `durations` | `['10m', '1h', '24h', '7d']` | Length of the first, second, third and every later ban. |
| `banPrivate` | `false` | The same switch as `privateAddresses: 'limit'`: also limit and ban private and loopback addresses. |
| `maxTracked` | `100000` | Most addresses remembered at a time; the least recently seen are forgotten first. |

A clear attack is worth 5 points, so the second one bans. Cross-site request refusals are worth
none. IPv6 clients are counted per /64 network. A banned address is answered with 403; with
`attach(server)` its direct connections are closed at once. `ban: false` switches strikes and bans
off; rate limits keep working.

## Scanners and bots

`scanner: { paths: true, userAgents: true, extensions: [...], allowPaths: null }`

- `paths`: refuse requests for things only a scanner asks for: `/.env`, `/.git/config`,
  `/wp-login.php`, `/phpmyadmin`, backup and dump files, editor swap files.
- `userAgents`: refuse the user agents of attack tools (sqlmap, nikto, nuclei and others).
- `extensions`: script extensions that this application does not serve (`php`, `asp`, `jsp`, `cgi`
  and others). Requests for them are refused.
- `allowPaths`: a path pattern for the exceptions, for example a real `/.well-known` file.

`aiCrawlers` decides what happens to the published user agents of AI crawlers (GPTBot,
ClaudeBot, CCBot, PerplexityBot, Bytespider, Google-Extended and about forty others).

| Value | Meaning |
| --- | --- |
| `'allow'` | They are treated like any other client. |
| `'limit'` (default) | They get their own rate limit, per crawler name and address: `max` requests per `window`. Over it, 429 with `bot.ai-crawler-limit`. Search crawlers (Googlebot, Bingbot) are not on the list and are not affected. |
| `'block'` | Every declared crawler is refused (`bot.ai-crawler`). |
| `{ mode, window, max, allow }` | `window` defaults to `'1m'`, `max` to `30`, `allow` is a list of crawler names that stay welcome. |

A crawler that lies about its user agent is not affected by any of this: it is a policy switch,
not a defence.

## Cross-site request forgery

`csrf: { mode: 'auto', trustedOrigins: [], exclude: null, sameSite: 'allow', referer: true, token: false }`

Browsers label every request with where it came from (`Sec-Fetch-Site`, then `Origin`, then
`Referer`). A state-changing request (anything but GET, HEAD, OPTIONS and TRACE) that was started
by another site is refused. No tokens, no changes to your forms.

| Option | Default | Meaning |
| --- | --- | --- |
| `mode` | `'auto'` | `'auto'`: check requests that carry cookies or HTTP authentication, because only those can be abused. `'strict'`: check every state-changing request. `'token'`: require a valid double-submit token on every state-changing request (`csrf.token-missing`, `csrf.token-invalid`). `'off'`. |
| `trustedOrigins` | `[]` | Other origins that may send such requests: `['https://app.example.com', '*.example.org']`. |
| `exclude` | none | Path pattern for routes that are meant to be called cross-site (webhooks, public APIs). |
| `sameSite` | `'allow'` | `'deny'` also refuses requests from sibling subdomains. |
| `referer` | `true` | When a browser sends neither `Sec-Fetch-Site` nor `Origin`, judge the request by the origin of its `Referer` (`csrf.cross-site-referer`). A `Referer` that is not an absolute URL gives no provenance at all and is refused as well (`csrf.opaque-referer`). `false` leaves such requests alone. A request with no `Referer` either is never refused by this step. |
| `token` | `false` | `true` or an object switches on the double-submit token. Setting `mode: 'token'` switches it on as well. |

Token options (`csrf.token`):

| Option | Default | Meaning |
| --- | --- | --- |
| `cookie` | `'ironwall.csrf'` | Cookie the token is handed out in. It is deliberately readable by scripts, because the page has to copy it into the request. |
| `header` | `'x-csrf-token'` | Header the token is expected in. |
| `field` | `'_csrf'` | Body field used when the header is absent (classic form posts). |
| `ttl` | `'12h'` | How long a token stays valid. |
| `secret` | a random 32-byte value per process | The HMAC key. Set it (at least 16 characters) when several processes have to accept each other's tokens; otherwise a restart invalidates every outstanding token. |

The token is stateless: a nonce and an expiry, signed with `secret`. Issue one and read it back
in your handler:

```js
const wall = ironwall({ csrf: { token: { secret: process.env.CSRF_SECRET } } });

app.get('/form', (req, res) => {
  const token = wall.csrfToken(req, res);      // sets the cookie, returns the value for the form
  res.send(formHtml(token));
});

wall.verifyCsrf(req, req.body);                // null when the request is good, a violation otherwise
```

In `'auto'` and `'strict'` mode a valid token is accepted as proof of intent even when the
browser labels say cross-site; in `'token'` mode nothing else is accepted. Requests from
non-browser clients carry none of the labels and are not affected unless `mode: 'token'` is set.

## Response headers and cookies

`headers: { ... }`. A header is only added when your application has not set it.

| Option | Default |
| --- | --- |
| `contentTypeOptions` | `true`: `X-Content-Type-Options: nosniff` |
| `frameOptions` | `'SAMEORIGIN'` |
| `referrerPolicy` | `'strict-origin-when-cross-origin'` |
| `hsts` | `'max-age=15552000; includeSubDomains'`, sent on HTTPS requests only |
| `crossOriginOpenerPolicy` | `'same-origin'` |
| `crossOriginResourcePolicy` | not set |
| `permittedCrossDomainPolicies` | `'none'` |
| `originAgentCluster` | `true` |
| `permissionsPolicy` | not set |
| `csp` | for HTML: `object-src 'none'; base-uri 'self'; frame-ancestors 'self'` |
| `cspApi` | for everything else: `default-src 'none'; frame-ancestors 'none'` |
| `removePoweredBy` | `true`: removes `X-Powered-By` |
| `corsSanity` | `true`: removes `Access-Control-Allow-Credentials` when it is combined with a wildcard or `null` origin |

The default policy for HTML is deliberately small: it cannot break your scripts, and it stops
plugins, `<base>` hijacking and framing by other sites. A policy that restricts scripts has to be
written for your pages; pass it as `csp` (a string, or a function `(req, res) => string` for nonces).

`cookies: { secure: true, sameSite: 'Lax', httpOnly: 'session' }` completes the `Set-Cookie`
headers your application sends: `Secure` on HTTPS, `SameSite=Lax` where none is given, and
`HttpOnly` for cookies whose name looks like a session (`sid`, `session`, `token`, `auth`, `jwt`,
`connect.sid`) but not for CSRF cookies, which scripts must read. `httpOnly: true` applies it to
all cookies, `false` to none. With `sensitivity: 'balanced'` the default is `false`. Attributes
your application set are never changed.

## Response checks

| Option | Default | Meaning |
| --- | --- | --- |
| `leakGuard` | `true` | A 5xx answer whose body contains a stack trace or a database error is replaced by a generic one, and reported. |
| `cacheDeception` | `true` | A personalised answer served under a static-looking address (`/account/x.css`) gets `Cache-Control: no-store, private`. |
| `openRedirect` | `'evasive'` | Checks redirects whose target came from the request. `'evasive'` refuses targets built to fool a validator (`//evil.example`, `/\evil.example`, embedded credentials, tabs, `javascript:`). `'strict'` refuses every external target not in `allowedRedirectHosts`. `'off'`. |
| `allowedRedirectHosts` | none | Hosts that redirects may point to. |
| `protoCanary` | `true` | Notices properties that appear on `Object.prototype` while the process runs, reports them, and in block mode removes them. |

## GraphQL

Queries on these paths are checked before your server parses them.

| Option | Default | Meaning |
| --- | --- | --- |
| `paths` | `['/graphql', '/api/graphql']` | Where GraphQL is served. |
| `maxDepth` | `12` | Deepest selection set (`graphql.too-deep`). |
| `maxAliases` | `30` | Most aliased fields (`graphql.too-many-aliases`). |
| `maxFields` | `2000` | Most fields in a document (`graphql.too-many-fields`). |
| `maxDirectives` | `50` | Most directives (`graphql.too-many-directives`). |
| `maxBatch` | `10` | Most operations in a batched request (`graphql.batch-too-large`). |
| `introspection` | `'auto'` | `'auto'` refuses `__schema` and `__type` queries when `NODE_ENV` is `production` and allows them otherwise; `true` always allows, `false` always refuses (`graphql.introspection`). |
| `maxCost` | `10000` | Query cost ceiling (`graphql.too-costly`). Each field costs its page size multiplied by the page sizes of its parents; a field with an explicit `first`, `last` or `limit` argument uses that number, a list-looking field without one uses `defaultListSize`, anything else costs 1. |
| `maxTokens` | `20000` | Most lexical tokens in a document; a longer one is refused unparsed (`graphql.too-many-tokens`). |
| `defaultListSize` | `20` | The page size assumed for a list field that names none. |
| `maxVariableBytes` | `'64kb'` | Largest `variables` object, serialised (`graphql.variables-too-large`). |
| `maxVariableDepth` | `16` | Deepest nesting inside `variables` (`graphql.variables-too-large`). |
| `persistedOnly` | `false` | `true` refuses any request that carries no persisted-query hash (`graphql.persisted-only`), which makes a schema unreachable to anything but your own client. |

Two more refusals are always on: a document with several operations and no `operationName`
(`graphql.ambiguous-operation`, which otherwise makes the limits meaningless because the server
chooses the operation), and a fragment cycle or unbalanced braces (`graphql.fragment-cycle`,
`graphql.unbalanced`).

## Language-model routes

Nothing in this section does anything until `llm.routes` names the paths whose values end up in a
prompt, or a route carries `llm: true`. Until then the helpers below are still available to your
own code, but no request and no response is touched.

| Option | Default | Meaning |
| --- | --- | --- |
| `routes` | `null` | Path pattern for the routes that feed a model. Nothing is scanned anywhere else. |
| `threshold` | `6` | Points at which a request is refused. Signal weights are 2 to 6. |
| `action` | `'block'` | `'monitor'` reports the same verdicts and refuses nothing. |
| `fields` | `null` | Limit the body scan to these keys (`['message', 'prompt']`), compared lower-case. Everything else in the body is then ignored. |
| `scanQuery` | `true` | Also score the query-string values of the route. |
| `scanWebsocket` | `true` | Also score WebSocket messages on the route (text, and the strings of JSON messages). |
| `scanHeaders` | `false` | Also score header values. Off because headers of ordinary clients never carry prompts. |
| `maxStrings` | `400` | Most strings of one request that are scored. A body with more is walked no further. |
| `maxScanBytes` | `'256kb'` | Most bytes of one string that are scored. A longer value is scanned up to this point and the finding is marked truncated. |
| `aggregate` | `true` | Add the weights of the distinct signals found anywhere in the request, so a payload split over two fields still reaches the threshold. `false` judges each string on its own. |
| `sanitize` | `true` | Remove invisible characters (tag characters, bidirectional controls, zero-width marks, other control characters) from the body before the application sees it, and report `llm.hidden-characters-removed`. Bodies over 4 MB are left alone. |
| `maxInputTokens` | `0` (off) | Refuse a body whose estimated token count is higher, with 413 and `llm.input-too-large`. The estimate is the one `wall.llm.estimateTokens()` makes. |
| `conversation` | `false` | Track scores across the turns of one conversation; see below. |
| `output` | `true` | Guard what the application sends back; see below. |

Every one of these keys can also be set on a single route, where it overrides the global value:

```js
ironwall({
  llm: { routes: ['/api/chat'], threshold: 6 },
  routes: [
    { path: '/api/agent', llm: { threshold: 4, conversation: true, output: { mode: 'block' } } },
    { path: '/api/summarise', llm: { fields: ['text'], output: false } },
    { path: '/api/internal', llm: false }                   // declared route, but not treated as one
  ]
});
```

### Conversations

`llm.conversation: true` or an object. A single borderline message is not an attack; twelve of
them in one conversation are someone working towards one.

| Option | Default | Meaning |
| --- | --- | --- |
| `header` | `'x-conversation-id'` | Request header that identifies the conversation. |
| `field` | `'conversation_id'` | Body field used when the header is absent. `null` switches the field off. With neither, the client address is used. |
| `threshold` | `12` | Summed score at which the conversation is refused (`llm.conversation-score`). |
| `halfLife` | `'10m'` | How fast the sum decays, so that a long well-behaved conversation forgets an early borderline message. |
| `action` | `'block'` | `'monitor'` reports only. |
| `maxKeys` | `50000` | Most conversations tracked at a time; the least recently seen are dropped first. |

### The output guard

`llm.output: true` (the default), `false`, or an object. It inspects what your handler writes on
an LLM route when the response is JSON, NDJSON, plain text or any other `text/*` type, and lets
every other content type through untouched.

| Option | Default | Meaning |
| --- | --- | --- |
| `mode` | `'redact'` | `'redact'` rewrites the answer: exfiltration URLs become `#blocked`, active content is removed, credentials are replaced, invisible characters are stripped. `'monitor'` only reports. `'block'` replaces the whole answer with a refusal. `'off'` is the same as `output: false`. |
| `allowedImageHosts` | `[]` | Hosts that images and links may point to even when they carry a payload: `['cdn.example.com', '*.example.com']`. |
| `maxBytes` | `'1mb'` | How much of a non-streaming answer is held back and inspected. A larger answer is let through unscanned, with `llm.output-too-large` reported. |
| `stream` | `true` | Guard `text/event-stream` answers token by token. `false` lets streams through. |
| `systemPrompt` | `null` | Your system prompt. A verbatim run of it in the answer is reported as `llm.output-system-prompt`; nothing of it is stored beyond an index. |
| `redactSecrets` | `true` | Count and replace credentials in the answer (`llm.output-secret`). |
| `minExfilLength` | `32` | How long a query, fragment, path segment or encoded blob in a URL has to be before it counts as carrying data. Ordinary links stay untouched. |

A non-streaming answer is buffered until `end()`, which adds the time it takes your handler to
produce it to the time before the first byte reaches the client. A streamed answer is released
continuously, minus a lookbehind window (2048 characters by default) that is held back so that a
URL split across two tokens is still seen; in `'block'` mode the stream is cut and an
`event: error` frame is sent instead.

### The helpers

These work with or without `llm.routes`, and are what an application uses for the parts no
middleware can see: retrieved documents, model answers it does not send verbatim, tool calls, cost.

| Call | Returns | What it is for |
| --- | --- | --- |
| `wall.llm.scanInput(text, opts?)` | `{ score, findings, bytes, truncated }` | Score one piece of user text. `opts`: `{ maxBytes, decode, obfuscation }`. |
| `wall.llm.sanitizeInput(text, opts?)` | `string` | Remove invisible characters. `opts` can keep any class: `{ control, bidi, zeroWidth, tags, joiners }`. |
| `wall.llm.fence(text, opts?)` | `string` | Wrap untrusted content in a delimiter the content cannot forge, with a header that tells the model it is data. `opts`: `{ source, id, label, note, maxBytes }`. |
| `wall.llm.scanDocument(text, opts?)` | `{ score, findings, safe, text, truncated }` | Score a retrieved document and return it sanitised and fenced. `opts`: `{ source, threshold = 6, sanitize, fence, maxBytes }`. |
| `wall.llm.safeContext(docs, opts?)` | `{ text, used, blocked, score }` | Build one context block from several documents, dropping the ones at or above the threshold. `opts`: `{ threshold = 6, drop, maxBytes, maxTotalBytes = 1mb }`. |
| `wall.llm.scanOutput(text, opts?)` | `{ findings, secrets, score, truncated }` | Inspect model output. `opts`: `{ allowedImageHosts, allowedLinkHosts, minExfilLength, systemPrompt, maxBytes, scanCode, toolInstructions, toolThreshold, toolBytes }`. |
| `wall.llm.sanitizeOutput(text, opts?)` | `{ text, changed, findings, secrets, truncated }` | The enforcing form of `scanOutput`. Only ever removes or replaces with inert ASCII, so applying it twice changes nothing. |
| `new wall.llm.StreamGuard(opts?)` | `push(chunk)`, `pushObject(delta)`, `end()` | Guard a token stream by hand. `opts`: the `scanOutput` options plus `{ mode, lookbehind = 2048, scanEvery = 256, sse, onFinding, onBlocked }`. |
| `wall.llm.guardStream(opts?)` | `Transform` | The same as a stream, for `pipeline(modelResponse, guardStream(), res)`. Emits `finding` and `blocked`. |
| `wall.llm.guardAsyncIterable(iterable, opts?)` | async generator | Wraps an SDK stream of strings or delta objects. |
| `wall.llm.guardResponse(response, opts?)` | `Response` | Wraps a `fetch` response; SSE framing is detected from its content type. |
| `wall.llm.redact(text)` | `{ text, count, kinds }` | Replace credentials. `wall.llm.findSecrets(text, limit?)` lists them instead; `wall.llm.SECRETS` is the pattern table. |
| `wall.llm.toolFirewall(spec)` / `wall.llm.tools(spec)` | `{ check, checkMany, wrap, run, session, taint, clearTaint, tools }` | Validate the tool calls a model asks for; see below. |
| `wall.llm.estimateTokens(input, opts?)` | `number` | Estimate the tokens of a string, a message or a list of messages. No tokenizer is involved; see LIMITATIONS. |
| `wall.llm.costOf({ model, inputTokens, outputTokens, cachedInputTokens })` | `{ usd, input, output, model, known }` | Price a call from the built-in table. An unknown model costs nothing and sets `known: false`. |
| `wall.llm.resolveModel(name)` | price entry or `null` | Resolve a dated or provider-prefixed model id. |
| `wall.llm.MODEL_PRICES`, `wall.llm.PRICES_AS_OF` | table, date string | List prices per million tokens, and the day they were checked. |
| `wall.llm.guardRequest({ messages, model, maxInputTokens, maxOutputTokens })` | `{ ok, id, detail, inputTokens, outputTokens, model }` | Per-request token caps before the call is sent. |
| `wall.llm.costBudget(name, opts)` | `CostBudget` | Spend limit per key and sliding window: `{ limit, window, by: 'usd' \| 'tokens', maxKeys }`, then `consume(key, amount)` → `{ allowed, used, remaining, resetMs }`. |
| `wall.llm.budget(name, opts)` | counter | The same `wall.budget()` as everywhere else: a count per key and window. |
| `wall.llm.conversations()` | `Conversations` | The tracker `llm.conversation` uses, for inspection or for scoring turns yourself. |
| `wall.llm.SIGNALS` | array | The prompt-injection signal table. |

The tool firewall takes a specification of what each tool may be asked to do:

```js
const fw = wall.llm.tools({
  unknown: 'block',                                   // a call to an undeclared tool is refused
  tools: {
    read_file: { args: { path: { type: 'string', required: true } }, paths: { base: '/srv/docs' } },
    http_get:  { args: { url: { type: 'string' } }, urls: { allowHosts: ['api.example.com'] } },
    run_shell: { shell: true, confirm: true }         // needs { approved: true } to pass
  }
});

fw.taint(retrievedDocument);                          // what the model has read this turn
const v = fw.check(call);                             // { allowed, id, detail, call }
const loop = fw.session({ maxSteps: 12, maxRepeats: 3, maxMs: 60000 });
```

It refuses undeclared tools and arguments, arguments of the wrong type or outside their range, a
path that leaves its base directory, a URL on the private network or outside its allowlist, shell
metacharacters in an argument that ends up in a command line, an argument copied out of tainted
content, a call that needs approval, and an agent loop that runs too long, too many steps or in
circles. Its verdict ids all start with `tool.`; they are returned to your code and are not HTTP
refusals.

## Uploads

`uploads: { blockExtensions: [...], strictMultipart: true, allowCompressed: false }`

- `blockExtensions`: file extensions that are refused in uploads: server-side scripts and
  executables (`php`, `phtml`, `jsp`, `asp`, `aspx`, `cgi`, `sh`, `exe`, `dll`, `jar`, `htaccess`
  and others). The last extension always counts; an inner one counts when it is a script type
  (`shell.php.jpg`).
- `strictMultipart`: refuse multipart bodies that two parsers could read differently: duplicate
  parameters, ambiguous filenames, bare line breaks, content after the final boundary. This is what
  parser-differential bypasses rely on.
- `allowCompressed`: accept multipart and binary bodies with a `Content-Encoding`. Off by default
  because their content cannot be inspected while streaming.

- `scanContent`: read the bytes of every file part and judge what they are, not only what the name
  and the `Content-Type` claim. On by default. It finds a program or a server-side script under any
  name (`upload.executable-content`), two formats in one file (`upload.polyglot`,
  `upload.script-in-image`), script in an SVG or an uploaded HTML file (`upload.svg-script`,
  `upload.html-script`), a PDF that acts when it opens (`upload.pdf-launch`, `upload.pdf-script`),
  and an archive that unpacks outside its folder or explodes (`upload.archive-*`). A file whose
  bytes are simply not the format its name claims is **recorded, not refused**
  (`upload.type-mismatch`): people rename files and browsers guess types.
- `scanBytes`: how much of each file is read, from the start and, for the formats whose structure
  lives at the end, from the end. Default `'32kb'`, so the cost of an upload does not grow with its
  size. A marker past that window is not seen.
- `maxScannedFiles`: file parts of one request held for inspection at a time. Default 4.
- `maxArchiveEntries`, `archiveBombRatio`: when an archive's entry list is itself the attack.
  Defaults 2048 entries and an uncompressed/compressed ratio of 200.

Nothing is unpacked, decompressed or rewritten: only a bounded window of each file is read. File
contents are not scanned for malware, and a format the inspector does not know is not a reason to
refuse an upload. Text fields of a multipart body are inspected like any other value.

## WebSocket

`websocket: { origins: null, requireOrigin: false, maxMessageBytes: '1mb', messages: 120, window: '10s', maxConnectionsPerIp: 30, inspect: true }`

| Option | Meaning |
| --- | --- |
| `origins` | Origins that may open a socket. Default: the site itself and `csrf.trustedOrigins`. |
| `requireOrigin` | Refuse handshakes without an `Origin` header (non-browser clients). |
| `maxMessageBytes` | Largest message. |
| `messages`, `window` | Messages per address per window. |
| `maxConnectionsPerIp` | Open sockets per address. |
| `inspect` | Run the rules over text messages (and the string values of JSON messages). |

Use `wall.ws(wss)` or `wall.socketio(io)`; a bare `attach(server)` covers the handshake only.

## Server

Applied by `wall.attach(server)`. `server: { ... }`

| Option | Default | Meaning |
| --- | --- | --- |
| `headersTimeout` | `'15s'` | Time a client has to send its headers. Only ever lowers the server's own value. |
| `requestTimeout` | unchanged | Time for the whole request. |
| `keepAliveTimeout` | unchanged | Idle time before a kept-alive connection is closed. |
| `maxRequestsPerSocket` | unchanged | Requests per connection. |
| `maxConnectionsPerIp` | `200` | Open connections per address. Connections from trusted proxies are not counted. |
| `http2ResetBudget`, `http2ResetWindow` | `100` per `'10s'` | Abnormal stream resets a client may cause per HTTP/2 session before the session is closed (rapid-reset attacks). |

## The refusal

```js
ironwall({
  response: {
    status: 403,
    message: 'Request blocked',
    json: (info) => ({ error: 'blocked', ref: info.id }),      // for API clients
    html: (info) => `<h1>Blocked</h1><p>Reference ${info.id}</p>`,
    exposeReason: false                                       // true tells the client which rule fired: development only
  },
  onBlock: (event, req) => metrics.increment('ironwall.block', { reason: event.reason })
});
```

Rate limits answer 429, oversized bodies 413, unsupported methods 405, malformed requests 400.
`info` is `{ id, status, reason? }`.

## Logging and failure behaviour

| Option | Default | Meaning |
| --- | --- | --- |
| `log` | one JSON line per event on standard error, at most 20 per second | A function receives every event object. `false` is silent; events are still emitted. |
| `failOpen` | `true` | When ironwall itself throws while inspecting a request, let the request through and emit `fault`. `false` answers 500 instead. |
| `rejectionHook` | `true` | Once a runtime guard is installed: keep an `IronwallError` that nobody caught from ending the process. Your own `unhandledRejection` listeners still run. |

Events: `block`, `monitor`, `ban`, `unban`, `warning`, `fault`.

## Runtime guard options

```js
wall.protectDb(client, {
  dialect: 'postgres',          // 'postgres' | 'mysql' | 'mariadb' | 'sqlite' | 'mssql' | 'standard'; detected when left out
  methods: ['query', 'execute'],// methods that take SQL text first; the common ones are found automatically
  style: 'async'                // how a refusal is reported without a callback: 'async' rejects, 'sync' throws
});

wall.protectOutbound({
  mode: 'tainted',              // 'tainted': destinations named by the current request. 'all': every call made while handling a request
  allowHosts: ['internal-api.local', '10.0.5.0/24'],
  egress: { allow: ['api.stripe.com', '*.amazonaws.com'], mode: 'block' }   // process-wide allowlist, also for dependencies
});

wall.fetch(url, init, {
  allowHosts: [], allowPrivate: false, maxRedirects: 5, timeout: 10000, maxBytes: 10 * 1024 * 1024, schemes: ['http:', 'https:']
});

wall.safePath(baseDirectory, userPath, { realpath: true });   // realpath also resolves symbolic links

wall.protectShell({
  mode: 'block',                // 'monitor' reports and lets the command run
  allow: ['git', 'convert']     // command names that are never refused, compared by base name
});

wall.protectFs({
  mode: 'block',                // 'monitor' reports and lets the call through
  allow: ['/srv/uploads']       // absolute directories whose contents are never refused
});

wall.protectMongo(client, {
  mode: 'block',                // 'monitor' reports and lets the query run
  methods: ['find', 'updateOne']// query methods to wrap; the driver's usual ones are found automatically
});
```

All three — `protectShell`, `protectFs`, `protectOutbound` — are installed when the firewall is
created, so the calls above are only needed to pass options. `runtime` says which of them the
firewall installs:

```js
ironwall({ runtime: false });                                    // none of them
ironwall({ runtime: { fs: false } });                            // shell and outbound only
ironwall({ runtime: { outbound: { mode: 'all' } } });            // the options of the protect* call
```

The database guard is not among them: it needs the client object (`wall.protectDb(client)`).
Because the wrappers have to be in place before another module takes its own reference to
`child_process` or `fs`, create the firewall at the top of the server file. A second firewall in
the same process does not replace what the first installed.

`protectShell` and `protectFs` patch `child_process` and `fs` once; a later call with different
options replaces the options, so the last call decides. `protectMongo()` without a client looks
for installed MongoDB and Mongoose drivers, guards their prototypes and returns the labels of
what it wrapped; passing the client, database, collection or model is the tested route.
`wall.checkQuery(doc, opts?)` checks one filter, update document or pipeline by hand and returns
`{ ok, id, detail }` without reporting anything: with `{ inputs: [...] }` against those values,
otherwise against the request being handled. It never throws.

`wall.safePath()` throws an `IronwallError` when the path would leave the base directory. Such an
attempt is also reported and the request refused with 403, whatever your code does with the
error. A name that is merely unusable (a reserved device name, a trailing dot) only throws, and
answering it is up to you. Reporting needs to know which request a path came from: that is known
for every request that starts after the first call to `wall.safePath()`, or from the beginning if
any `protect*` guard is installed.
