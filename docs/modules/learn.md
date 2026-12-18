# learn: watching before enforcing

The `learn` module decides nothing about a request. It runs after the response has been sent and
whenever the firewall reports a decision, and keeps a store of what it has seen: the routes of the
application, what every rule in learn would have done, and to whom. From that it promotes and
demotes rules, lists the decisions only the team can take, and proposes configuration.

It adds no `pre` or `head` hook: 0 microseconds before the application runs. Its `done` hook costs
about 0.5 to 1.3 microseconds per request, after the response has left.

```js
const wall = ironwall();           // learn is on; nothing to configure
wall.learn.stats();                // routes, rules in learn, the moves made so far
wall.learn.decisions();            // the open decisions
wall.learn.proposal();             // the suggested answers as an options object
wall.learn.promote('rule.id');     // move a rule out of learn (or: promote(id, 'block'))
wall.learn.demote('rule.id');      // undo a promotion, or one state down
wall.learn.reportFalsePositive('rule.id', req);
wall.learn.evaluate();             // run the promotion check now
wall.learn.flush();                // write the store now
```

Options, all optional:

| Option | Default | Meaning |
|---|---|---|
| `learn.dir` | `.ironwall/` in the working directory (or `IRONWALL_LEARN_DIR`) | where the store's file `learn.json` is kept |
| `learn.persist` | `true`; `false` in a test run (`NODE_ENV=test`, `node --test`, a `*.test.js` entry file) or with `IRONWALL_LEARN_DIR=off` | keep the store in memory only |
| `learn.readOnly` | `false` | read the store, never write it: for a second process that only reports |
| `learn.apply` | `false` | `true` merges `ironwall.learned.json` from the working directory; a string names another file |
| `learn.promoteAfter` | `'7d'` | how long a rule is watched before it may leave learn |
| `learn.promoteRequests` | `5000` | and over how many (weighted) requests |
| `learn.demoteAfter` | `3` | distinct legitimate-looking clients within `demoteWindow` that bring a rule down; `false` switches it off |
| `learn.demoteWindow` | `'24h'` | |
| `learn.newClientAfter` | `'10m'` | how long an anonymous client counts a tenth |
| `learn.minEvidence` | `5` | weighted requests before a route or origin becomes a decision, or a route counts as known |
| `learn.routeRequests` | `100` | weighted requests (and `promoteAfter`) before a route's shape counts as settled |
| `learn.decided` | `{}` | decisions the team has answered: `{ 'origin:https://old.example': 'deny' }` |
| `learn.maxRoutes`, `learn.maxFields` | `2000`, `40` | table sizes |

The store's file is written atomically, at most every 30 seconds, never while a request is handled,
and once when the process ends. It holds route names, counts, field names and JSON types, rule
counters and moves. It never holds a value, an address or a credential. With a deployment secret
(`secret` or `IRONWALL_SECRET`) the file is signed, and a file that was changed or signed for another
deployment is ignored with a warning. A damaged or foreign file is ignored with a warning; a directory
that cannot be written (serverless, read-only image) switches persistence off with one warning and
learning goes on in memory. A file can put a rule in learn, guard or block; it can never switch a
rule off. Several processes sharing one directory each keep their own counts and the last writer
wins; give each worker its own `learn.dir` if that matters.

Events on the firewall (`wall.on(name, fn)`) and in the log (`action`): `promote`, `demote`, `learn`
(a rule new to this deployment started in learn), `hold` (a learning rule touched a legitimate-looking
client and will not promote by itself).

## ONE-06 Automatic promotion

**What it stops.** A protection staying in learn for ever because nobody came back to switch it on. A rule in learn that has watched enough traffic without touching a legitimate-looking client moves itself to guard (certainty `strong`) or block (certainty `confirmed`).

**Default.** On. A rule is promoted when it has been in learn for 7 days, at least 5000 weighted requests passed the traffic it watches (all requests; state-changing ones for `csrf.*`; the routes concerned for `auth.*`, `graphql.*`, `llm.*`), and none of its hits came from a client that looked legitimate. Rules of certainty `app` are never promoted by themselves: they become an open decision. Every move is logged (`action: 'promote'`), emitted (`wall.on('promote')`), written to the store and reversible: `wall.learn.demote(id)` or `ironwall decisions --demote <rule>`. A rule a person moved down is not promoted again by itself. A rule whose state the options name (`rules.modes`) is left alone.

**Configure.** `learn: { promoteAfter: '14d', promoteRequests: 20000 }`. A module that knows where its rules run says so with `guard.modules.instances.get('learn').api.watch('money.*', 'write')`.

**Test it.** `node --test test/learn-promote.test.js` ("promotion: a rule that watched long enough ..."), or at run time: `wall.learn.stats().rules` shows `requests`, `age`, `hits`, `legit` and `ready` per rule, and `wall.learn.evaluate()` returns the rules it just moved.

## ONE-07 Generated configuration

**What it stops.** Configuration nobody writes: public routes, tiers and trusted origins stay unset because finding them out is work. The firewall proposes them from what it saw.

**Default.** Proposing is on, applying is off. `wall.learn.proposal()` returns a plain options object: `routes` with `public` and `tier` (keys are learned route names such as `"GET /users/:n/orders"`), `csrf.trustedOrigins`, `rules.modes`, per-route `rules.modes`, and `learn.decided` for what was answered with "no". `ironwall apply` writes it to `ironwall.learned.json` together with the decisions, their evidence and the observed shapes (field names and types, content types, other modules' facets) for review. Suggestions are added to an existing file; what is already in it is kept. Nothing in the file takes effect until the firewall is started with `learn: { apply: true }`. Routes the options declare are matched before learned ones, and `rules.modes` of the options win. A file that is present but invalid stops the start with a `TypeError` instead of being skipped. Observed shapes and content types are written for review only; no option consumes them yet.

**Configure.** `learn: { apply: true }` or `learn: { apply: './config/ironwall.learned.json' }`. Command: `ironwall apply [--write <file>] [--dir <dir>] [--dry-run] [--json]`.

**Test it.** `npx ironwall apply --dry-run` after the application has served traffic, or `node --test test/learn-decisions.test.js` ("nothing is applied silently ...").

## ONE-09 Open-decisions list

**What it stops.** Guessing. What only the team can know is asked, with the answer the traffic suggests, instead of being assumed.

**Default.** On. `wall.learn.decisions()` merges what the modules ask at startup with what the store derives: routes answered 2xx without a credential (`route.public:<route>`, suggestion `public: true`, or `false` when the path says "admin", "internal", "billing" and the like; static files are one decision per folder), cross-origin `Origin` values (`origin:<origin>`, allow only when signed-in requests from it were answered), state-changing routes without a tier (`route.tier:<route>`, `critical` for payment and credential paths, `public` for anonymous forms, else `sensitive`), and rules (`rule.ready:<id>`, `rule.conflict:<id>`, `rule.demoted:<id>`). Each decision has a stable `id`, `question`, `suggestion`, `evidence` (the counts), a machine-readable `answer`, `since` and `age`/`ageDays`; ages survive restarts. A decision closes when the configuration answers it or its id is listed in `learn.decided`. The derived ones are also in the startup report (`wall.report().decisions`).

**Configure.** `learn: { minEvidence: 20 }` raises the weighted request count a route or origin needs; `learn: { decided: { 'origin:https://old.example': 'deny' } }` closes a decision. Command: `ironwall decisions [--dir <dir>] [--json]`.

**Test it.** `npx ironwall decisions`, or `console.table(wall.learn.decisions().map(({ id, suggestion, ageDays }) => ({ id, suggestion, ageDays })))`.

## ONE-14 Upgrade safety

**What it stops.** An update that blocks real traffic on the day it is installed. A rule this deployment has not seen before starts in learn, whatever state its module declares, and earns its promotion like any other (ONE-06).

**Default.** On when the store persists (the default). The store remembers the package version and every declared rule id. On a later start, a rule or family id that is not in that list and would guard or block is moved to learn and logged (`action: 'learn'`, reason "new since 1.0.0"). On a first start, with nothing remembered, nothing is moved. Checks the package enforced before rules were declared (the catalogue families such as `sqli.*`) are never treated as new, and a rule whose state the options name is left to the options. Without persistence (`learn.persist: false`, or a directory that cannot be written) there is no memory of the last version and the startup report says so.

**Configure.** `rules: { modes: { 'new.rule': 'block' } }` enforces a new rule at once; `wall.learn.promote('new.rule')` does it at run time.

**Test it.** `node --test test/learn-promote.test.js` ("upgrade safety: ..."). In a deployment: after an update, `wall.learn.stats().history` lists the rules that started in learn.

## REAL-08 Shadow first

**What it stops.** A new rule or a learned schema refusing real users before anybody has seen what it does. Both are evaluated on live traffic first: every would-have-acted hit is counted per rule with the number of distinct clients and how many of them looked legitimate (signed in, or answered normally before and after, with no finding of another sure rule).

**Default.** On. Rules in learn report (`action: 'monitor'`, `state: 'learn'`) and refuse nothing. A rule that touched a legitimate-looking client is held (`action: 'hold'`) and becomes the decision `rule.conflict:<id>` with the routes concerned. The learned schema is the rule `learn.unknown-field` (certainty `app`, so it starts in learn): once a route has settled (100 weighted requests and 7 days) a JSON or form body with a top-level field the route's real clients never sent is reported. It enforces only when a person promotes it, and it is rolled back by REAL-28 if real users then run into it. While it enforces, the shape is closed; in learn the shape keeps growing through clients that count fully.

**Configure.** `learn: { routeRequests: 500 }` for when a route's shape counts as settled; `wall.learn.promote('learn.unknown-field')` or `rules: { modes: { 'learn.unknown-field': 'guard' } }` to enforce the learned schema.

**Test it.** `node --test test/learn-promote.test.js` ("shadow first ...", "learned schema ..."); at run time `wall.learn.stats().rules.find((r) => r.id === 'learn.unknown-field')`.

## REAL-28 Automatic demotion

**What it stops.** A rule that keeps stopping real users until somebody notices. A rule in guard or block that is seen acting against legitimate-looking clients moves one state down by itself (block to guard, guard to learn) and raises an alert.

**Default.** On: 3 distinct clients within 24 hours. Evidence is a client that got past the guard (waited out the cool-down or passed the application's `stepUp`), was then answered normally, is signed in or was answered normally before, and has no finding of another sure rule; an address unbanned by hand (`wall.unban`), counted for the rule that last blocked it; and `wall.learn.reportFalsePositive(rule, req)`. Confirmed rules whose category is an attack payload (`injection`, `payload`, `exploit`) and undeclared checks are exempt from automatic evidence; only operator reports bring them down. The move is logged and emitted as `demote`, a warning names the rule and how to restore it, and the rule becomes the decision `rule.demoted:<id>`. It is not promoted again by itself.

**Configure.** `learn: { demoteAfter: 5, demoteWindow: '12h' }`; `learn: { demoteAfter: false }` switches the automatism off (operator reports are then only counted).

**Test it.** `node --test test/learn-promote.test.js` ("demotion: ..."), or `wall.on('demote', console.log); for (let i = 0; i < 3; i++) wall.learn.reportFalsePositive('some.rule');`.

## CTRL-03 Promotion workflow

**What it stops.** Rules going straight to blocking. The workflow is detect-only first, then enforcement, per rule: learn (reported, counted, never refused), then guard or block by ONE-06 or by a person.

**Default.** On. Rules of certainty `app` and rules new to a deployment (ONE-14) start detect-only. Promotion is automatic for `strong` and `confirmed` rules and manual for `app` rules. Each step is in `wall.learn.stats().history` and in the log.

**Configure.** By hand: `wall.learn.promote(id[, state])`, `wall.learn.demote(id[, state])`, or from a shell `ironwall decisions --promote <rule> [--to guard|block]` and `--demote <rule>`; the running firewall takes the request at its next sweep (within 30 seconds) and logs it. A deployment with a secret only takes requests signed with it: run the command with `IRONWALL_SECRET` set. Thresholds: see ONE-06.

**Test it.** `node --test test/learn-decisions.test.js` ("one command reverses a move ...").

## ACC-06 Nothing that needs knowledge of the app blocks

**What it stops.** A protection that guesses about the application and refuses a real request because of the guess.

**Default.** Rules of certainty `app` start in learn, are never promoted automatically, and show up in the open decisions when they are ready (`rule.ready:<id>`) or in conflict (`rule.conflict:<id>`). The acceptance test registers a module that raises an `app` finding with status 403 and 10 strikes from every hook on every request, with no configuration: every request reaches the application, every finding is reported as `monitor`, nobody is banned, and every `app` rule any registered module declares is in learn.

**Configure.** Nothing to configure. A team that has answered the decision enforces the rule with `rules.modes` or `wall.learn.promote`.

**Test it.** `node --test test/learn-decisions.test.js` ("ACC-06: ...").

## AIDEF-21 Poisoning protection for baselines

**What it stops.** An attacker teaching the store that an attack is normal: sending a hostile field, origin or route often enough for it to be learned, or hurrying a rule out of learn with requests of its own.

**Default.** On. Every observation is weighted by its client. A client that is anonymous and was first seen less than 10 minutes ago, or that a sure rule (certainty `confirmed` or `strong`) has a finding against, counts 0.1; others count 1, up to 500 full-weight observations per client and hour. Findings of `app` rules do not count against a client, because those rules misfire on the real users the store has to learn from. Promotion thresholds, decisions, known routes, free-text detection and learned field shapes all use the weighted counts. A full table keeps what counts more: low-weight values cannot push out what real clients send. A settled route's shape grows only through full-weight clients, and a field has to appear in 0.5% of the route's bodies to belong to it. Origins are suggested as trusted only from signed-in requests the application answered. Other modules get the same weight with `api.weight(ctx)` and `api.observe(ctx, facet, value)`.

**Configure.** `learn: { newClientAfter: '30m' }`.

**Test it.** `node --test test/learn-store.test.js` ("poisoning: ...").

## For other modules

```js
const learn = guard.modules.instances.get('learn');      // undefined when the module is off
learn.api.routes();                                      // [{ key, method, path, tier, hits, firstSeen, lastSeen, state }], busiest first
learn.api.knowsRoute('GET /users/:n/orders');            // true once trusted clients used it (minEvidence)
learn.api.fieldKind(R.routeKey(ctx), 'body', 'comment'); // 'prose' | JSON type | 'mixed' | ''
learn.api.observe(ctx, 'automation', 'acme-monitor');    // count a value for this route, weighted by trust
learn.api.seen(route, facet); learn.api.count(route, facet, value); learn.api.distinct(route, facet); learn.api.facet(facet);
learn.api.get('key', 'x-api-key'); learn.api.set('key', 'x-api-key', { count: 3 });   // small persisted tallies, never a secret
learn.api.weight(ctx);                                   // 1 or 0.1
```
