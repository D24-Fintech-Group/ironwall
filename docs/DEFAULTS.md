# What is on by default

`const wall = ironwall()` with no options. Everything in the first table is already working;
nothing in it waits for configuration. The second table is what records rather than refuses, and
the third is the short list only you can answer.

The values are in `lib/core/presets.js` (`DEFAULTS`), and every option is described in
[docs/CONFIGURATION.md](CONFIGURATION.md).

## On, and refusing

| Protection | Default | What it refuses |
| --- | --- | --- |
| Mode and sensitivity | `mode: 'block'`, `sensitivity: 'strict'` | a finding acts rather than being logged |
| Injection rules | on | SQL, NoSQL, command, template, LDAP, XPath, deserialisation, traversal, SSRF and XSS payloads in path, query, headers, cookies, JSON, forms and WebSocket messages |
| Protocol checks | on | smuggling framing, malformed `Host`, null bytes and overlong UTF-8, absolute-form targets, framework-internal headers, `alg: none` tokens |
| Forwarding headers | `trustProxy: 'auto'` | a client's forged address: the header is believed from Cloudflare, from a declared proxy and from a peer on your own network, nobody else |
| Rate limit | 300 requests per minute per address | the flood, with 429 |
| Sign-in limit | 10 failures per 5 minutes, 60 attempts, 20 per account | credential stuffing and spraying |
| Probe limit | 40 not-found and 30 denied per minute | directory and permission sweeps |
| Bans | 10 strikes, decaying by half every 10 minutes, 10m → 1h → 24h → 7d | the address that keeps trying |
| Scanner recognition | on | sqlmap, nikto, nuclei and friends by user agent; `/.env`, `/.git/config`, `/wp-login.php` and script extensions by path |
| Risk scoring | guard at 50, block at 85 (`sensitive` routes) | a request carrying several weak signals at once; a `guard` verdict is a timed 429 cool-down a person pays once |
| Request shape | 1 MB body, 25 MB upload, 4096-byte URL, 100 headers, 500 parameters, JSON depth 32, 30 s body timeout | memory exhaustion and parser abuse, with 413 |
| Uploads | on | 41 dangerous extensions, a file whose bytes are a program or a script, an archive that unpacks outside its folder or explodes |
| CSRF | `mode: 'auto'` | a cross-site form post that carries a cookie or HTTP authentication |
| GraphQL | depth 12, 30 aliases, cost 10000, batch 10, introspection off in production | a query written to cost the server more than it costs the client |
| WebSocket | 1 MB messages, 120 per 10 s, 30 connections per address | a cross-site handshake, payloads in messages, message floods |
| Response headers | nosniff, `SAMEORIGIN`, referrer policy, HSTS, COOP, a base CSP | sent where your application set none, never over your own header |
| Cookies | `Secure`, `SameSite=Lax`, `HttpOnly` on session cookies | attributes the browser needs, added without changing a cookie's scope |
| Leak guard | on | stack traces, internal paths and keys in an error response |
| Open redirect | `'evasive'` | `//evil.example`, `\evil.example`, `javascript:`, embedded credentials and control characters in a `Location` built from a request value |
| AI crawlers | `'limit'`, 30 per minute each | GPTBot, ClaudeBot, Bytespider, Google-Extended and about forty others, past that pace. Search crawlers are not on the list |
| Runtime guards | `runtime: true` | a request value that becomes shell syntax, steers a file path out of its folder, or names an internal destination for an outbound call |
| Eight protection modules | on | credential and sign-in abuse, response and cookie hygiene, API and GraphQL budgets, campaign scoring, extraction limits, the false-positive guard, the learner, observability |

## On, and recording

These watch and report. They refuse nothing, because only the application knows whether the thing
they see is wrong - `wall.report()` lists them, and `rules: { modes: { 'auth.tenant-mismatch':
'block' } }` promotes one when you are sure.

| Finding | What it means |
| --- | --- |
| `auth.id-enumeration`, `auth.foreign-object-id`, `auth.tenant-mismatch`, `auth.privilege-field` | one account reaching for another's identifiers, or sending a field it should not own |
| `api.mass-assignment` | a request carrying `role`, `isAdmin`, `balance`, `verified`, `owner` or `tenant` |
| `api.*` contract findings | a route answering something its learned shape does not contain |
| `path.outside-app-root` | the application reading or writing outside the folders it works in during a request |
| `web.redirect-external`, `web.cache-*` | a redirect off the site, an answer a shared cache may store |
| `upload.type-mismatch` | a file whose bytes are not the format its name claims |
| `agentguard.*` | machine pace, document harvesting, bulk extraction - promoted automatically after seven quiet days over 5,000 requests |

A rule that records can never hide the checks that come after it, and its weight towards the risk
score is capped, so recording alone never refuses a request by the back door.

## What only you can decide

| Decision | Default without it | Set it with |
| --- | --- | --- |
| The names this application answers to | the `Host` is checked for shape, not against a list | `domains: 'example.com, www.example.com'` |
| Which routes pass text to a model | prompt-injection scanning runs on routes marked `llm: true` only | `llm: { routes: ['/api/chat'] }` or `llm: false` |
| Which fields take free text from people | a signature match in any field is refused | `real: { prose: ['POST /support body.message'] }` |
| Which key ids may sign your tokens | an unknown `kid` cannot be told from a valid one | `auth: { tokens: { keyIds: [...] } }` |
| Where script may load from | the base policy has `object-src`, `base-uri` and `frame-ancestors`, no `script-src` | `headers: { csp: ... }` or `wall.web.nonce(res)` |
| Which browser features the application uses | no `Permissions-Policy` is sent | `web: { permissionsPolicy: true }` |
| The database client | the other three runtime guards are installed; this one needs the object | `wall.protectDb(pool)` |
| Who the signed-in user is | users are known only when a library sets `req.user` | `identify: (req) => ({ user, tenant })` |

`npx ironwall report` prints exactly this list for your configuration, with the line to paste.

## Deliberately off

Each of these refuses traffic that a real client sends, so it is a decision rather than a
default. The reasoning is in [docs/LIMITATIONS.md](LIMITATIONS.md).

| Setting | Default | Turning it on refuses |
| --- | --- | --- |
| `csrf.token` | `false` | every form and API call that does not echo the double-submit token |
| `csrf.mode: 'strict'` | `'auto'` | cross-origin calls that carry a bearer token, which is not ambient authority |
| `websocket.requireOrigin` | `false` | every non-browser client, and browsers always send `Origin` anyway |
| `emptyUserAgent: 'block'` | `'allow'` | `curl`, Kubernetes probes and uptime checkers |
| `graphql.persistedOnly` | `false` | every client that sends a query string |
| `requireProxy` | `false` | anything that reaches the origin directly - correct behind a CDN, an outage anywhere else |
| `headers.permissionsPolicy`, `web.coep` | off | nothing, silently: they switch off browser features and third-party embeds |
| `privateAddresses: 'limit'` | `'exempt'` | nothing, but it counts an unnamed load balancer as one client for everybody behind it |
| `failOpen: false` | `true` | the request, when ironwall itself throws. A critical route already fails closed |
| `underAttack` | `false` | halves every rate limit; meant for the hour you are under attack |

## Making it stricter in one line

```js
ironwall({ preset: 'strict' })    // paranoid sensitivity, fails closed, tighter thresholds and limits
ironwall({ preset: 'api' })       // JSON only, no HTML, smaller bodies, strict redirects
ironwall({ preset: 'fintech' })   // strict, plus money-route tiers and much tighter limits
ironwall({ preset: 'trading' })   // api, fails closed, streaming connection limits
```

A preset is merged **under** your options, so anything you set yourself still wins.
[docs/CONFIGURATION.md](CONFIGURATION.md) lists what each one changes.
