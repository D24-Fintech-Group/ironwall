# Contributing

Thank you for helping. This file says how the project is laid out and what a change needs before
it can be merged.

## Setup

```sh
cd ironwall
npm install          # three development tools: ws, typescript, @types/node
npm test             # about 40 seconds
```

Node.js 22 or later for development. The library itself has no dependencies; please keep it so.

## Layout

| Path | What |
| --- | --- |
| `index.js`, `index.mjs`, `index.d.ts` | public entry points and type declarations |
| `lib/guard.js` | the request pipeline: client, protocol, limits, inspection, verdict, refusal |
| `lib/engine.js`, `lib/normalize.js`, `lib/ac.js` | rule engine: decoding, literal prefilter, scoring |
| `lib/rules/` | the pattern rules, by area |
| `lib/body.js`, `lib/multipart.js`, `lib/graphql.js` | body handling |
| `lib/protocol.js`, `lib/csrf.js`, `lib/response.js` | protocol checks, cross-site check, response hardening |
| `lib/ratelimit.js`, `lib/reputation.js`, `lib/scanner.js` | limits, strikes and bans, scanner recognition |
| `lib/rasp/` | runtime guards: SQL, shell, file system, outbound requests |
| `lib/adapters/` | Fastify, Koa, fetch handlers, ws, Socket.IO |
| `lib/server.js`, `lib/tls.js`, `lib/doctor.js`, `lib/llm.js` | server hardening, TLS options, CLI checks, language-model helpers |
| `test/*.test.js` | the test suite (`node:test`) |
| `test/corpus/` | attack and legitimate values, one per line |
| `test/tools/` | reports: corpus, held-out sets, pattern timing |
| `bench/overhead.js` | the benchmark |

## What every change needs

- `npm test` passes. New behaviour comes with a test that fails without the change.
- No new runtime dependency and no install script. Development-only tools are discussed first.
- Public options and methods are added to `index.d.ts`, `docs/CONFIGURATION.md` and `CHANGELOG.md`.
- Claims in the documentation are things that were measured or tested. If something was not
  verified, the documentation says so.

## Adding or changing a rule

A rule is an object in one of the files under `lib/rules/`:

```js
{ id: 'ssrf.wildcard-dns',          // category.name
  s: 3,                             // score, 1 (weak hint) to 5 (certain on its own at every sensitivity)
  l: 1,                             // lowest sensitivity that loads it: 1 balanced, 2 strict, 3 paranoid
  lits: ['nip.io', 'sslip.io'],     // lower-case literals; the pattern only runs on values that contain one
  d: 'wildcard DNS name ...',       // one line for `ironwall rules`
  re: /.../ }                       // tested against the normalised value
```

Before opening a pull request:

1. **Corpus.** Add attack lines to `test/corpus/attacks.txt` under the right `##` section, and
   legitimate look-alikes to `test/corpus/benign.txt`: the ordinary sentences, names and code-like
   text that your pattern must not match. One value per line; a prefix such as `@header` or
   `@path`, followed by a blank, sets where it is sent. Use the generic, publicly documented test strings for the
   attack class. Nothing that targets a real system, no real credentials or addresses.
2. **Score.** A score of 5 refuses on its own even at `balanced`. Use it only for values that have
   no innocent reading. Prefer two rules of 2 and 3 that add up over one rule of 5 that sometimes
   fires on prose.
3. **Linear time.** A pattern must not backtrack super-linearly. Bound every repetition
   (`{0,40}` instead of `*`), never nest quantifiers over overlapping classes, and avoid `\s*`
   next to something that can also match white space. Then run:

   ```sh
   node test/tools/redos-report.js 20000     # every rule against adversarial inputs
   npm test                                  # redos.test.js enforces it
   ```

4. **Results.** `npm run corpus` must show every attack refused and no legitimate value refused at
   the default sensitivity.

### Held-out sets

`test/corpus/heldout*.txt` exist to estimate how the rules do on input they were not tuned on.
The moment a held-out line is used to adjust a rule, that set stops being held out. If you fix a
miss from one of them, say so in the pull request; the set's recorded numbers in
`test/heldout.test.js` are then updated as a regression check, and a new set has to be written
before anyone quotes a detection rate again. Do not tune against a set and then report its numbers.

## Performance and memory

The request path runs for every request of every user. Two rules that are easy to break:

- **Never assign a function literal straight to a property in per-request code.**
  `res.end = function () { ... }` makes V8 allocate the closure in the old generation, and one of
  those per request keeps the whole request alive until the next full garbage collection. Bind it
  to a name first (`const end = function () { ... }; res.end = end;`), or use a shared function.
  `test/memory.test.js` checks this statically and under load.
- **Measure.** `npm run bench` before and after. Part A is the stable number.

## Style

- CommonJS, `'use strict'`, two spaces, semicolons, single quotes. No build step.
- Comments explain why, not what. User-facing messages are plain sentences.
- Errors caused by wrong configuration throw at start-up. Errors while handling a request never throw out of ironwall.

## Reporting security problems

Not here: see [SECURITY.md](SECURITY.md).

## Licence

By contributing you agree that your contribution is licensed under the MIT licence of this project.
