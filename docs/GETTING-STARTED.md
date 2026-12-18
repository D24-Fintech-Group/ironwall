# Getting started

From `npm install` to a server you can leave running. Five steps, about ten minutes, and the
last two are the ones most teams skip and should not.

Everything here is the default behaviour. What each default does, and which handful of decisions
are yours, is [docs/DEFAULTS.md](DEFAULTS.md). Every option is
[docs/CONFIGURATION.md](CONFIGURATION.md).

## 1. Install

```sh
npm install ironwall
```

Node.js 20 or later (tested on 22, 24 and 26). No dependencies, and installing runs no scripts.

## 2. Add the firewall, first

```js
const ironwall = require('ironwall');
const wall = ironwall({ domains: 'example.com, www.example.com' });

app.use(wall);          // Express, Connect, NestJS: before the body parsers and the routes
wall.attach(server);    // any http/https/http2 server: WebSocket upgrades, connection limits, timeouts
```

Both lines together are safe - a request is inspected once - and `wall.attach(server)` alone is
enough for frameworks that do not take middleware. [Wiring it
in](../README.md#wiring-it-in) has the exact form for Fastify, Koa, Hapi, Next.js, `ws` and
Socket.IO.

**Put `ironwall()` at the top of the file**, above the modules that will handle requests. Creating
the firewall also wraps `child_process`, `fs`, `http`, `https` and `fetch`, and a module that took
its own reference to `fs.readFile` before that keeps calling the unguarded one.

## 3. Name the site

```js
ironwall({ domains: 'example.com, www.example.com' })
```

This is the one thing the firewall cannot work out for itself, and the one setting that switches
on every check that has to know which site this is: a forged `Host` is refused instead of
poisoning password-reset links, a form post or a socket from anywhere else is cross-site, and a
redirect built from a request value may only point at your own names.

- A comma-separated string, an array, or whole origins pasted in (`https://app.example.com/`);
  the scheme, port and path are dropped.
- `www.` of a name you give is yours as well, so `example.com` covers `www.example.com`. Every
  other subdomain is named or refused; `*.example.com` covers them all when you mean that.
- Off-site redirect targets you use on purpose - a payment page, a sign-in provider - go in
  `allowedRedirectHosts: ['checkout.stripe.com']`.
- Health checks that dial an address rather than a name keep working.

Nothing else is required. Rate limits, bans, the rules, the uploads, the response headers and the
runtime guards are already on.

## 4. See it work

Start the server, then:

```sh
curl -i "http://localhost:3000/?id=1'%20OR%20'1'='1"
# HTTP/1.1 403 Forbidden
# Request blocked (ref 005a576d27ba)

curl -i "http://localhost:3000/?q=Alice%20O%27Neill"
# HTTP/1.1 200 OK        <- an apostrophe in a name is not an attack
```

The client gets a reference, never the reason. The reason is in your log, one JSON line per
decision:

```json
{"action":"block","reason":"sqli.quote-bool","status":403,"ip":"203.0.113.9","url":"/?id=1'%20OR%20'1'='1","score":8}
```

## 5. Read the report, answer what it asks

```sh
npx ironwall report      # what is on, in which state, and what only you can decide
npx ironwall coverage    # a score and a table: every protection against every route
npx ironwall doctor      # the runtime around the process: Node.js version, flags, permissions
```

`report` ends with a short list of **open decisions**: the questions that need somebody who knows
the application. There are usually five or six, and they are the difference between a firewall
that is on and one that fits:

| It asks | Because | You answer with |
| --- | --- | --- |
| Which host names does this application answer to? | only you know them | `domains: 'example.com'` |
| Which routes pass user text to a language model? | prompt-injection scanning runs there | `llm: { routes: ['/api/chat'] }`, or `llm: false` |
| Which fields take free text from people? | a support message may contain anything | `real: { prose: ['POST /support body.message'] }` |
| Which key ids may sign your tokens? | an unknown `kid` is then a forgery | `auth: { tokens: { keyIds: [...] } }` |
| Where may this application load script from? | the default policy has no `script-src` | `headers: { csp: "script-src 'self'" }` |
| Which browser features does it use? | switching off one you use breaks it silently | `web: { permissionsPolicy: true }` |

Answer the ones you can, leave the rest: each is an improvement, none is required for the
firewall to protect.

## Deploying

### Behind nginx, Caddy, Traefik, Docker or Kubernetes

Nothing to configure. A peer on your own network is read as the reverse proxy it is, and the
address it forwards is the visitor's, so rate limits, strikes and bans apply per visitor and
`Secure` cookies and HSTS are sent on a connection the proxy terminated.

Make sure the proxy sets the header: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`
in nginx, which Caddy, Traefik and the Kubernetes ingress do by themselves. If nothing in front of
the server sets it, use `trustProxy: false`.

### Behind a CDN

Name it, so its visitors are told apart rather than counted as one edge address:

```js
ironwall({
  domains: 'example.com, www.example.com',
  trustProxy: 'cloudflare',     // or your CDN's published ranges
  requireProxy: true            // refuse anything that reached the origin directly
});
```

Cloudflare is recognised without this, but naming it also lets `requireProxy` lock the origin.
[docs/DEPLOYMENT-HARDENING.md](DEPLOYMENT-HARDENING.md) has the rest of that story.

### Several processes or machines

Counters and bans live in one process. Give every instance the same `secret` (or
`IRONWALL_SECRET`, at least 32 characters) so that challenge tokens and the learning store agree,
and put shared rate limits in the CDN or load balancer.

## Rolling out on traffic you cannot afford to break

```js
ironwall({ mode: 'monitor', domains: 'example.com' })   // refuses nothing, reports everything
```

Run it for a day, read `wall.report()` and the decision log, then switch to `mode: 'block'`. The
learning module watches in the background either way: a rule that only records is promoted once it
has been quiet for seven days over at least 5,000 requests.

`npx ironwall report --json` in CI gives you the same list to diff between releases.

## When something legitimate is refused

1. Find the line in the log. It names the rule (`reason`), the parameter and the value that
   matched.
2. Decide which of these it is:

| Situation | Answer |
| --- | --- |
| One field takes free text (a support message, a code paste box) | `real: { prose: ['POST /support body.message'] }` |
| One route takes content that looks like markup on purpose | `routes: [{ path: '/posts', allowHtml: true }]` |
| One rule is wrong for this application | `rules: { modes: { 'sqli.comment': 'learn' } }` - it then records instead of refusing |
| A whole path never needs inspecting (a health check, a metrics endpoint) | `skip: ['/healthz', '/metrics']` |
| A client of yours is being limited | `allowlist: [{ address: '203.0.113.0/24', owner: 'payments team', expires: '2027-06-30' }]` |

Reach for `mode: 'monitor'` or `rules.disable` only to buy time: both switch off more than the
thing that went wrong, and the report lists them as loosened settings until they are gone.

3. If it is a false positive in a rule rather than in your configuration, it is a bug worth
   reporting: [SECURITY.md](../SECURITY.md) and [CONTRIBUTING.md](../CONTRIBUTING.md).

## Checklist before you call it done

- [ ] `ironwall()` is created at the top of the entry file, above the request-handling modules.
- [ ] `domains` names every host the application answers to, including staging.
- [ ] `npx ironwall report` has no open decision you meant to answer.
- [ ] `wall.protectDb(pool)` is called with your database client - the one guard that needs it.
- [ ] `IRONWALL_SECRET` is set if more than one process serves the site.
- [ ] The decision log goes somewhere a person reads.
- [ ] `npx ironwall doctor` is clean on the production image.
