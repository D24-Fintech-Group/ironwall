'use strict';

// Cross-site request forgery, token mode.
//
// By default ironwall uses what the browser says about where a request came from
// (Sec-Fetch-Site, Origin, Referer), which needs nothing from the application. Where that is not
// enough - a proxy that strips those headers, or a client that has to prove intent explicitly -
// there is the stateless double-submit token: a random nonce and an expiry signed with a secret,
// handed out in a readable cookie and echoed back in a header or a form field. Nothing is stored
// on the server; the signature is the proof.
//
//   node examples/csrf-token.js

const http = require('node:http');
const ironwall = require('ironwall');

const wall = ironwall({
  log: false,
  csrf: {
    mode: 'token',               // every state-changing request must carry a valid pair
    token: {
      // Keep this out of the source and the same across your processes, or the tokens one
      // process issues will not verify in another. Omit it and a per-process secret is used.
      secret: process.env.CSRF_SECRET || 'a-secret-of-at-least-16-characters',
      header: 'x-csrf-token',    // the default
      field: '_csrf',            // the form-field fallback
      ttl: '12h'
    },
    exclude: ['/manual']         // this one is checked by the handler instead
  }
});

wall.on('block', (e) => console.log('  [refused]', e.reason, e.detail ? '- ' + e.detail : ''));

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');

  if (url.pathname === '/form') {
    // Issues the token and sets its cookie on this response. The page puts the value in a hidden
    // field or reads the cookie from script and sends it as a header.
    const token = wall.csrfToken(req, res);
    res.setHeader('Content-Type', 'application/json');
    return res.end(JSON.stringify({ csrf: token }));
  }

  if (url.pathname === '/transfer') {
    // Nothing to do here: a request without a valid pair never reaches this handler.
    res.setHeader('Content-Type', 'application/json');
    return res.end(JSON.stringify({ transferred: true }));
  }

  // A route the middleware is told to skip (a webhook, an upload handled elsewhere) can ask
  // for the same judgement by hand, and decide for itself what to do with the answer.
  if (url.pathname === '/manual') {
    const v = wall.verifyCsrf(req);
    res.statusCode = v === null ? 200 : v.status;
    res.setHeader('Content-Type', 'application/json');
    return res.end(JSON.stringify(v === null ? { ok: true } : { error: v.id }));
  }

  res.statusCode = 404;
  res.end('{}');
});

wall.attach(server);

server.listen(0, '127.0.0.1', async () => {
  const base = 'http://127.0.0.1:' + server.address().port;
  const post = (path, headers) => fetch(base + path, {
    method: 'POST',
    headers: Object.assign({ 'content-type': 'application/json' }, headers),
    body: JSON.stringify({ amount: 100, to: 'acct-42' })
  }).then(async (r) => r.status + ' ' + (await r.text()).trim());

  console.log('1. the page asks for a token');
  const page = await fetch(base + '/form');
  const cookie = page.headers.getSetCookie().find((c) => c.startsWith('ironwall.csrf='));
  const token = (await page.json()).csrf;
  console.log('  Set-Cookie:', cookie);
  console.log('  token in the page:', token);

  const jar = cookie.split(';')[0]; // what a browser would send back

  console.log('\n2. the form posts both halves');
  console.log('  ->', await post('/transfer', { cookie: jar, 'x-csrf-token': token }));

  console.log('\n3. another site posts with the cookie the browser attaches, but no header');
  console.log('  ->', await post('/transfer', { cookie: jar, origin: 'https://evil.example' }));

  console.log('\n4. a header the attacker made up');
  console.log('  ->', await post('/transfer', { cookie: jar, 'x-csrf-token': 'aaaaaaaaaaaaaaaa.9999999999999.bbbbbbbb' }));

  console.log('\n5. a token from a different pair');
  const other = (await (await fetch(base + '/form')).json()).csrf;
  console.log('  ->', await post('/transfer', { cookie: jar, 'x-csrf-token': other }));

  console.log('\n6. verifyCsrf() called by the handler itself, on a route the middleware skips');
  console.log('  with the pair    ->', await post('/manual', { cookie: jar, 'x-csrf-token': token }));
  console.log('  without a header ->', await post('/manual', { cookie: jar }));
  console.log('  without a cookie ->', await post('/manual', { 'x-csrf-token': token }));

  console.log('\n7. a GET changes nothing and needs no token');
  console.log('  ->', (await fetch(base + '/transfer')).status);

  server.close();
  wall.close();
});
