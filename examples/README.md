# Examples

Small, complete programs. Each one runs from a checkout of this repository:

```sh
node examples/http-server.js
```

| File | Shows | Needs |
| --- | --- | --- |
| `http-server.js` | the shortest useful setup on a plain `node:http` server | nothing |
| `express.js` | Express with body parsers, per-route settings, events | `npm install express` |
| `behind-cloudflare.js` | origin lock: only the CDN may talk to the server | nothing |
| `raw-sql.js` | the query guard on string-built SQL, with the SQLite driver built into Node.js | Node.js 22.5 or later |
| `runtime-guards.js` | the shell, file and outbound guards that come with the firewall | nothing |
| `monitor-first.js` | trying ironwall on live traffic without refusing anything | nothing |
| `websocket.js` | `ws` server: handshake, messages, limits | `npm install ws` |
| `fastify.js` | Fastify plugin | `npm install fastify` |
| `koa.js` | Koa middleware | `npm install koa` |
| `fetch-handler.js` | handlers that take a `Request` and return a `Response` | nothing |
| `https-post-quantum.js` | TLS options with hybrid key exchange | a certificate |
| `llm-endpoint.js` | the language-model helpers on their own, without a server | nothing |
| `llm-chat.js` | a chat endpoint: input scanning, body sanitisation, the output guard, a token budget | nothing |
| `llm-rag.js` | retrieval: `scanDocument`, `safeContext` and `fence`, with one poisoned document | nothing |
| `llm-stream.js` | an SSE answer through `guardStream()`, with its client | nothing |
| `llm-tools.js` | an agent loop behind `toolFirewall`: schema, paths, SSRF, approval, taint, budget | nothing |
| `mongo.js` | the NoSQL guard refusing operator injection, against a stand-in driver | nothing |
| `csrf-token.js` | the double-submit token: `wall.csrfToken()` and `verifyCsrf()` | nothing |

The six examples in the lower half of the table, and `llm-endpoint.js` and `fetch-handler.js`,
drive themselves and exit; the others start a server and wait for you. All of them were run while
preparing this release except `express.js`, `fastify.js` and `koa.js`: those frameworks could not
be installed in the build environment.

In your own project the first line is `const ironwall = require('ironwall');` exactly as here.
