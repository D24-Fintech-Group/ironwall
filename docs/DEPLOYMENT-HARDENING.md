# Deployment hardening

ironwall runs inside your Node.js process. Several things that matter for security live outside
it. This is the short list, in the order in which they usually pay off.

## 1. Keep the origin unreachable except through the CDN

The scenario: someone finds the address of your server (old DNS records, certificate
transparency logs, an e-mail header, a misconfigured subdomain) and connects to port 443 directly,
past the CDN and its protections.

Three locks, strongest first. Use the first if you can, and the third in any case.

**No open port at all.** A tunnel from the server out to the CDN (Cloudflare Tunnel is one) means
the server accepts no inbound connections. There is nothing to find.

**A firewall that only admits the CDN.** In a cloud security group or on the host:

```sh
# ufw: allow HTTPS from Cloudflare only (the lists are published at these addresses)
for range in $(curl -s https://www.cloudflare.com/ips-v4) $(curl -s https://www.cloudflare.com/ips-v6); do
  ufw allow proto tcp from "$range" to any port 443
done
ufw deny 443/tcp
```

Re-run it when the list changes. Other CDNs publish their ranges the same way. Mutual TLS between
CDN and origin (Cloudflare calls it Authenticated Origin Pulls) proves that a connection comes from
*your* CDN account's edge, not just from the CDN's address space.

**The lock inside the application.**

```js
ironwall({
  domains: 'example.com, www.example.com',
  trustProxy: 'cloudflare',
  requireProxy: true,
  originSecret: { header: 'x-origin-auth', value: process.env.ORIGIN_SECRET }
});
```

`originSecret` matters more than it looks: address ranges of a CDN are shared by all its
customers, so an attacker can route requests to your origin through *their own* account at the
same CDN. A secret header that your CDN configuration adds (in Cloudflare: Rules, Transform Rules,
Modify Request Header) is something only your account sends.

Also:

- Do not serve anything on the bare address: `domains` answers unknown host names with 421.
- A proxy on the same machine needs no setting - a peer on your own network is read as a proxy
  and the address it forwards is the visitor's. Bind Node.js to `127.0.0.1` so nothing else can
  reach it, and name the proxy in `trustProxy: 'loopback'` if you want it stated in the config.
- Use the CDN's strict TLS mode so that the CDN verifies your origin certificate.

## 2. Put shared limits where all traffic passes

ironwall counts per process. For a limit that holds across processes and machines, and for floods,
use the rate limiting, bot management and managed firewall rules of the CDN or load balancer.
The two layers work together: the CDN absorbs volume, ironwall sees the decoded request and what
the application does with it.

## 3. Keep Node.js and dependencies current

```sh
npx ironwall doctor      # this runtime against the latest security releases
npm audit                # known vulnerabilities in dependencies
npx ironwall audit       # lockfile hygiene: install scripts, git and URL dependencies, missing integrity
```

- Commit the lockfile. Install with `npm ci`, and with `--ignore-scripts` wherever your
  dependencies allow it: most supply-chain attacks of the last years ran in an install script.
- Prefer fewer dependencies. Each one is code you run with your privileges.
- Do not install a release in the hour it appears. Most malicious versions are removed within a
  day; a release-age setting in the package manager, where it has one, automates the wait.
- Run CI with read-only tokens. Publish with short-lived credentials.

## 4. Start Node.js with less power

| Setting | Effect |
| --- | --- |
| `NODE_ENV=production` | frameworks stop sending stack traces |
| `--disable-proto=delete` | removes the `__proto__` accessor; ends one family of prototype pollution |
| `--disallow-code-generation-from-strings` | `eval` and `new Function` throw; ends most code-injection gadgets (check that no dependency needs them) |
| `--permission --allow-fs-read=/app --allow-fs-write=/app/uploads` | the process can only touch the listed paths and cannot start child processes or workers unless allowed (Node.js 22 and later; test carefully) |
| never `--inspect` on a reachable interface | the debugger is remote code execution by design |
| never `NODE_TLS_REJECT_UNAUTHORIZED=0`, never `--insecure-http-parser` | both remove protections other code relies on |

`npx ironwall doctor` warns about the last three and about running as root.

## 5. Run as nobody

- A dedicated user without a shell, not root. In containers: `USER node`, a read-only root file
  system, `--cap-drop=ALL`, `--security-opt=no-new-privileges`.
- Store uploads outside the application directory, under names you generate, and serve them from
  a different host name with `Content-Disposition: attachment` where possible.
- On AWS, require IMDSv2 with a hop limit of 1; on other clouds use the equivalent. It takes the
  credentials out of reach of a server-side request forgery.
- Give the process an outbound allowlist if it only talks to a few services, at the network level
  and with `wall.protectOutbound({ egress: { allow: [...] } })`.

## 6. Give the database user only what the application needs

- No `DROP`, `ALTER`, `FILE`, `SUPER`, no access to other schemas. Use a separate user for migrations.
- A statement timeout, so that an injected `SLEEP` cannot hold connections.
- Parameterised queries everywhere. `wall.protectDb()` is the net under the code that is not
  there yet, not a reason to leave it that way.

## 7. Authentication and sessions

ironwall slows down guessing. The rest is yours:

- Hash passwords with Argon2id or scrypt. Offer passkeys or a second factor.
- Session cookies: `HttpOnly`, `Secure`, `SameSite=Lax` or `Strict`, a `__Host-` prefix, rotation on login.
- Verify JSON Web Tokens with a fixed algorithm list and your own keys.
- Check authorisation on every object access, on the server, by the logged-in identity.

## 8. Write a Content Security Policy for your pages

The default policy ironwall adds cannot break a page, and therefore cannot stop inline script. A
policy with nonces does:

```js
ironwall({
  headers: {
    csp: (req, res) => `default-src 'self'; script-src 'self' 'nonce-${res.locals.nonce}'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`
  }
});
```

## 9. Watch it

- Send ironwall's events to wherever your logs go: `ironwall({ log: (e) => logger.warn(e) })`.
- Alert on `fault` events (ironwall failed and let a request through), on a jump in bans, and on
  any `sqli.query`, `cmdi.command`, `cmdi.argument`, `path.traversal` or `ssrf.private-address`
  event from a runtime guard. Those mean a payload passed the patterns and reached your code: a
  real vulnerability is behind it.
- Keep incident references. A user who reports "blocked, reference 005a576d27ba" can be matched to
  the exact log line.

## 10. TLS

- TLS 1.3 at the edge, HSTS with a long lifetime once you are sure, automatic certificate renewal.
- Hybrid post-quantum key exchange is on by default at the large CDNs. When Node.js terminates TLS
  itself, `https.createServer(wall.tls({ key, cert }), app)` enables it on Node.js 24.
- HTTP/2 between CDN and origin where offered; it removes the ambiguity that request smuggling
  between HTTP/1.1 hops depends on.
