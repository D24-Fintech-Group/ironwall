'use strict';

// Handlers that take a web-standard Request and return a Response (the style of Hono, Remix
// and similar frameworks). The wrapped handler has the same signature.
//   node examples/fetch-handler.js

const ironwall = require('ironwall');

const wall = ironwall();

const handler = wall.fetchHandler(async (request) => {
  const url = new URL(request.url);
  return new Response(JSON.stringify({ ok: true, path: url.pathname }), { headers: { 'content-type': 'application/json' } });
}, {
  // Where the client address comes from depends on the platform; tell ironwall how to find it.
  clientIp: (request) => request.headers.get('x-real-ip') || '127.0.0.1'
});

// A framework would call the handler for each request. Here it is called by hand.
(async () => {
  const good = await handler(new Request('http://localhost/items?page=2'));
  console.log('ordinary request ->', good.status, await good.text());

  const bad = await handler(new Request("http://localhost/items?id=1'%20OR%20'1'='1"));
  console.log('injection        ->', bad.status, (await bad.text()).trim());

  const post = await handler(new Request('http://localhost/api/comments', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ text: '<script>alert(1)</script>' })
  }));
  console.log('script in JSON   ->', post.status);

  wall.close();
})();
