# Protection modules

Everything below is on after `ironwall()`, with no configuration. A module is one area of
protection; it declares the rules it can raise, and the policy decides what each rule may do
(`block`, `guard`, `learn` or `off` - see "How a protection behaves" in the README).

Switch one off entirely with `ironwall({ <name>: false })`, configure it with
`ironwall({ <name>: { ... } })`, and move a single rule with
`rules: { modes: { 'api.page-size': 'learn' } }` or at run time with `wall.policy.move(...)`.

`npx ironwall report` prints every module, the state of its rules and the decisions only your
team can make. `npx ironwall coverage` prints the same thing per route, with a score.

| Module | Option | What it is for |
| --- | --- | --- |
| [real](#real) | `real` | never block real users: field treatment, known automation, framework conventions |
| [auth](#auth) | `auth` | sign-in, session, token and sign-up abuse |
| [web](#web) | `web` | response headers, cookies, CORS, caching, the HTTP envelope |
| [api](#api) | `api` | request shapes, paging, batching, GraphQL limits |
| [agentguard](#agentguard) | `agentguard` | automated attackers, decoys, extraction limits, agent sessions |
| [learn](#learn) | `learn` | watch first, enforce once the application is known |
| [obs](#obs) | `obs` | counters, decision log, incident timeline, audit chain |
| [reporting](#reporting) | `reporting` | coverage score, per-route table, the catalogue |

---

## real

**What it stops.** The firewall turning away people who are not attacking. A password is a value
nobody should scan or log; a support message is prose, and prose contains words that look like
SQL; a health checker is not a scanner; Strapi's filter syntax is not NoSQL injection.

**Default.** Credential fields (25 names) are checked for type and length only, never scanned and
never logged, and never appear in an event or in a URL the package writes. Free-text fields the
application declares are judged by a higher bar. Health checks from internal addresses are not
counted. Crawlers that document reverse DNS are verified in the background, so a real Googlebot is
not treated as somebody pretending to be one. Framework conventions (Strapi today) are recognised
from what is installed, so the operator syntax the framework documents is accepted exactly where
it documents it and refused everywhere else.

**Configure.**

```js
ironwall({
  real: {
    prose: ['comment', 'body.message', 'POST /support/:id/notes text'],
    relax: { 'query.q': ['sqli'] },          // this field, these rules only
    passwordFields: ['secret_answer'],
    conventions: ['strapi'],                 // or [] to accept no operator syntax anywhere
    healthPaths: ['/internal/alive']
  }
});
wall.real.report();                          // what was stopped that looked legitimate
```

**Test it.** `node --test test/real-fields.test.js`

---

## auth

**What it stops.** Credential stuffing (many accounts from one client), password spraying (one
password across many accounts), pressure on one account from many clients, tokens that can never
verify (`alg: none`, an embedded key, a malformed segment), session identifiers in URLs, and
sign-up bursts.

**Default.** Sign-in routes are recognised by path and body. Evidence is counted per client, per
account and per password, each as a keyed hash - no credential is stored. A client past the limit
waits two seconds, doubling to sixty. A wait belongs to what the evidence was about: pressure on
one account holds that account, spraying holds that password, everything else holds the client.
Rows that need your user table (object ownership, tenant isolation, privilege fields) run in
learn and appear as decisions.

**Configure.**

```js
ironwall({
  auth: {
    signIn: { failures: 5, accountClients: 5, windowMs: 900000 },
    spraying: { accounts: 6 },
    stuffing: { accounts: 10, successRate: 0.1 },
    tokens: { keyIds: ['prod-2026-01'] }     // closes auth.token-unknown-kid
  }
});
```

**Test it.** `node --test test/limits.test.js test/proxy-defaults.test.js`

---

## web

**What it stops.** Answers a browser would mishandle: a missing or weak policy, a cookie the
browser silently drops, a reflected origin with credentials, a signed-in answer a shared cache
may store, an open redirect built from a request value. On the way in: duplicated singleton
headers, oversized header blocks, compressed bodies that inflate out of proportion, framing that
does not belong to the protocol version.

**Default.** Security headers are added only where the application set none - a header your code
sets is never overwritten. Cookie attributes that cannot change a cookie's scope are completed;
`Path` and `Domain` are never touched, and a conflict is reported instead. Advice about your own
configuration (cache rules, policy strength, CORS) is counted for `wall.web.findings()` and the
report rather than written to the decision log, so the log stays what an operator wants to read.

**Configure.**

```js
ironwall({
  web: {
    maxHeaderBytes: 32768,
    maxCompressionRatio: 100,
    credentialedCache: true,                 // enforce cache rules for signed-in answers
    permissionsPolicy: 'camera=(), geolocation=()'
  }
});
wall.web.nonce(res);                         // a nonce policy for this response
```

**Test it.** `node --test test/web-output.test.js test/web-envelope.test.js`

---

## api

**What it stops.** An endpoint being used as a data tap: page sizes and offsets no interface
asks for, paging out more rows than a session needs, identifier enumeration, batching used to
multiply one request into a hundred, and GraphQL queries past the depth, alias, cost or
introspection limits.

**Default.** Each route's shape is learned from the traffic your application actually answers
(100 clean requests over ten minutes) before anything is held to it. A batch is counted only when
the items really are operations - an order with line items or a page of records is an ordinary
body and is never counted as a batch. GraphQL limits are enforced where the configuration says
GraphQL lives; on a path it was never told about, a GraphQL document is reported, not refused.

**Configure.**

```js
ironwall({
  api: {
    maxPageSize: 1000,
    maxOffset: 100000,
    bulk: { rows: 50000, windowMs: 300000 },
    batch: { maxItems: 100, itemsPerMinute: 1000, authorize: (item, ctx) => allowed(item, ctx) }
  }
});
```

**Test it.** `node --test test/api-batch.test.js test/graphql.test.js`

---

## agentguard

**What it stops.** An attacker driving a tool at the application, and an agent acting on behalf
of a user going further than it should.

**Default.** Evidence about one client is counted once per kind, not once per request: how many
unrelated attack families were tried, in how many stages, whether a refused payload came back in
another encoding, how fast new endpoints and parameters are touched. A client past both the score
and the refusal count gets one fixed answer for everything it sends - same body, same length, same
timing, nothing to learn from. Decoy paths and fields only an automated reader finds are planted;
touching one is a confirmed finding. Download, export and crawl limits are enforced; the
behavioural judgements (pace, exploration speed, error harvesting) ship in learn, because a
legitimate integration also behaves like a machine.

**Configure.**

```js
ironwall({
  agentguard: {
    flagScore: 100, flagRefusals: 25,        // what it takes to be treated as a campaign
    downloads: { files: 200, window: 600000, concurrent: 6 },
    exports: { max: 20 },
    bait: true                               // publish the decoy in a header on HTML answers
  }
});
const session = wall.agentguard.session('run-42', { steps: 50, tools: 20, usd: 2 });
```

**Test it.** `node --test test/modules.test.js` (states and chaining) and the campaign rows of
`npx ironwall report`.

---

## learn

**What it stops.** A new protection breaking an application the package has never seen. Every
rule that could stop a real user starts in learn; the module watches clean traffic and promotes a
rule once it has enough evidence, or demotes one that was seen stopping real clients.

**Default.** Routes, tiers, trusted origins and rule modes are learned in memory and, outside
tests, written to `.ironwall/` in the working directory. Nothing is sent anywhere. A rule is
promoted after enough clean requests over enough time; a rule that stopped three distinct
**signed-in** accounts, or that an operator reports through `ironwall decisions`, is held or moved
down, with an event and a warning. Evidence from an anonymous request does not count: anyone can
make one, and a rule that any three visitors can switch off is not a rule. The store is signed
with the deployment secret, or, when there is none, with a key of its own kept beside it in
`.ironwall/key`; a file that is not signed with that key is ignored with a warning.

**Configure.**

```js
ironwall({ learn: { persist: false } });            // memory only
ironwall({ learn: { dir: '/var/lib/ironwall' } });  // or IRONWALL_LEARN_DIR
ironwall({ learn: { apply: true } });               // use what was learned, not only report it
```

```sh
npx ironwall decisions          # what only your team can answer
npx ironwall apply --write ironwall.config.js
```

**Test it.** `node --test test/learn-store.test.js test/learn-promote.test.js test/learn-decisions.test.js`

The whole store, its promotion rules and every option are described in
[docs/modules/learn.md](modules/learn.md).

---

## obs

**What it stops.** Flying blind. Every decision is a structured event with a stable schema;
counters, a latency histogram, an incident timeline per client and a hash-chained audit log are
available without any external service.

**Default.** Counters and the timeline are in memory and bounded. Secrets never reach an event:
values pass the redactor, and the URL in an event is written with its credential parameters
removed. The log is rate-capped so a flood cannot fill a disk.

**Configure.**

```js
ironwall({ obs: { service: 'checkout-api', audit: { file: '/var/log/ironwall.jsonl' }, sample: 1 } });
wall.obs.metrics();                     // counters and histograms as an object
wall.obs.prometheus();                  // the same in Prometheus text format
wall.obs.incidents();                   // the recent decisions, newest first
wall.obs.incident(id);                  // one incident by the reference the client was given
wall.obs.verify();                      // check the audit chain has not been rewritten
```

**Test it.** `npx ironwall report --json`

---

## reporting

**What it stops.** Not knowing what is protected. It turns the catalogue of protections, their
states and the routes that have been seen into a score, a table and a build gate.

**Default.** On. The startup report is printed once (or available as `wall.report()`), and the
commands read `ironwall.config.js` when there is one.

**Configure.**

```sh
npx ironwall coverage --json
npx ironwall gate --min 80 --max-decision-age 30 --write-baseline
```

**Test it.** `node --test test/report-catalog.test.js`
