'use strict';

/**
 * An ordinary request must start with a score of zero.
 *
 * Scores add up across the values of a request, so points given to a header that every client
 * sends ("Accept: *\/*" once read like a SQL comment marker) would bring every request closer to
 * refusal. The header sets below are what common clients send by default.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const ironwall = require('..');
const { listen, close, request } = require('./helpers/http');

const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const CLIENTS = {
  curl: { 'user-agent': 'curl/8.5.0', accept: '*/*' },
  wget: { 'user-agent': 'Wget/1.21.4', accept: '*/*', 'accept-encoding': 'identity', connection: 'Keep-Alive' },
  axios: { accept: 'application/json, text/plain, */*', 'user-agent': 'axios/1.7.9', 'accept-encoding': 'gzip, compress, deflate, br' },
  'node fetch': { accept: '*/*', 'accept-language': '*', 'sec-fetch-mode': 'cors', 'user-agent': 'node', 'accept-encoding': 'gzip, deflate' },
  'python requests': { 'user-agent': 'python-requests/2.32.3', 'accept-encoding': 'gzip, deflate, br, zstd', accept: '*/*', connection: 'keep-alive' },
  'go http': { 'user-agent': 'Go-http-client/2.0', 'accept-encoding': 'gzip' },
  okhttp: { 'user-agent': 'okhttp/4.12.0', 'accept-encoding': 'gzip', connection: 'Keep-Alive' },
  postman: { 'user-agent': 'PostmanRuntime/7.43.0', accept: '*/*', 'postman-token': '4f1e9d2c-7a3b-4c5d-8e6f-0a1b2c3d4e5f', 'cache-control': 'no-cache', 'accept-encoding': 'gzip, deflate, br', connection: 'keep-alive' },
  'chrome navigation': {
    'sec-ch-ua': '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"', 'sec-ch-ua-mobile': '?0', 'sec-ch-ua-platform': '"Windows"',
    'upgrade-insecure-requests': '1', 'user-agent': CHROME,
    accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
    'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', 'sec-fetch-user': '?1', 'sec-fetch-dest': 'document',
    'accept-encoding': 'gzip, deflate, br, zstd', 'accept-language': 'en-US,en;q=0.9,ar;q=0.8', priority: 'u=0, i',
    cookie: '_ga=GA1.1.1234567890.1734400000; _gid=GA1.1.987654321.1734400000; session=s%3Aj4k2l1m0n9.b8v7c6x5z4; theme=dark; consent={"analytics":true}'
  },
  'chrome fetch': {
    'sec-ch-ua-platform': '"macOS"', 'user-agent': CHROME, accept: 'application/json', 'content-type': 'application/json',
    'sec-ch-ua': '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"', 'sec-ch-ua-mobile': '?0',
    'x-requested-with': 'XMLHttpRequest', 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty',
    referer: 'http://localhost/dashboard?tab=orders&page=2', 'accept-encoding': 'gzip, deflate, br, zstd', 'accept-language': 'en-GB,en;q=0.9', priority: 'u=1, i'
  },
  'chrome image': { 'user-agent': CHROME, accept: 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8', 'sec-fetch-dest': 'image', 'sec-fetch-mode': 'no-cors', 'sec-fetch-site': 'same-origin', referer: 'http://localhost/' },
  firefox: {
    'user-agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0', accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'accept-language': 'en-US,en;q=0.5', 'accept-encoding': 'gzip, deflate, br, zstd', dnt: '1', 'sec-gpc': '1', 'upgrade-insecure-requests': '1',
    'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate', 'sec-fetch-site': 'none', 'sec-fetch-user': '?1', priority: 'u=0, i', te: 'trailers'
  },
  safari: {
    'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15',
    accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8', 'accept-language': 'en-GB,en;q=0.9', 'accept-encoding': 'gzip, deflate, br', 'sec-fetch-dest': 'document'
  },
  'ios app': { 'user-agent': 'Shop/3.2.1 (com.example.shop; build:412; iOS 18.2.0) Alamofire/5.10.2', accept: '*/*', 'accept-language': 'en-AE;q=1.0, ar-AE;q=0.9', 'accept-encoding': 'br;q=1.0, gzip;q=0.9, deflate;q=0.8' },
  'android app': { 'user-agent': 'Dalvik/2.1.0 (Linux; U; Android 15; Pixel 9 Build/AP4A.250105.002)', 'accept-encoding': 'gzip', connection: 'Keep-Alive' },
  'api client with a token': {
    'user-agent': 'acme-sdk-node/4.1.0', accept: 'application/json', authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    'idempotency-key': '0b9f1c2e-3d4a-4b5c-8d6e-7f8091a2b3c4', 'x-request-id': '01JF2Z8Q4W8K3M5N7P9R1T3V5X'
  },
  'conditional request': { 'user-agent': CHROME, accept: '*/*', 'if-none-match': 'W/"5f-1934a7c3b0e"', 'if-modified-since': 'Wed, 16 Dec 2026 10:00:00 GMT', range: 'bytes=0-1023' },
  'stripe webhook': { 'user-agent': 'Stripe/1.0 (+https://stripe.com/docs/webhooks)', accept: '*/*; q=0.5, application/xml', 'stripe-signature': 't=1734400000,v1=5257a869e7ecebeda32affa62cdca3fa51cad7e77a0e56ff536d0ce8e108d8bd,v0=6ffbb59b2300aae63f272406069a9788598b792a944a07aba816edb039989a39' },
  'github webhook': { 'user-agent': 'GitHub-Hookshot/7a1b2c3', accept: '*/*', 'x-github-event': 'push', 'x-github-delivery': '72d3162e-cc78-11e3-81ab-4c9367dc0958', 'x-hub-signature-256': 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17' },
  'uptime monitor': { 'user-agent': 'Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)', accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8', 'cache-control': 'no-cache' },
  googlebot: { 'user-agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', accept: 'text/html,application/xhtml+xml,application/signed-exchange;v=b3,application/xml;q=0.9,*/*;q=0.8', from: 'googlebot(at)googlebot.com', 'accept-encoding': 'gzip, deflate, br' }
};

for (const sensitivity of ['strict', 'paranoid']) {
  test('requests from common clients start with a score of zero (' + sensitivity + ')', async () => {
    const events = [];
    const wall = ironwall({ sensitivity, log: (e) => events.push(e), rateLimit: false });
    const server = http.createServer((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(wall.info(req))); });
    wall.attach(server);
    const port = await listen(server);
    try {
      for (const name of Object.keys(CLIENTS)) {
        const r = await request(port, { path: '/api/orders?page=2&sort=created_at', headers: Object.assign({ host: 'localhost' }, CLIENTS[name]), noUserAgent: true });
        assert.equal(r.status, 200, name + ': ' + JSON.stringify(events.slice(-1)));
        assert.equal(r.json.score, 0, name + ' starts with a score of ' + r.json.score);
      }
      // Advice about the application's own response headers (cache, policy, cookie attributes)
      // is reported in learn and belongs to the operator, not to the request: it decides nothing.
      // Nothing else may be said about traffic this ordinary.
      const decisions = events.filter((e) => e.state !== 'learn');
      assert.equal(decisions.length, 0, JSON.stringify(decisions));
      assert.ok(events.every((e) => e.action === 'monitor'), JSON.stringify(events));
    } finally { wall.close(); await close(server); }
  });
}

test('a payload in the Accept header is still inspected', async () => {
  const wall = ironwall({ log: false, rateLimit: false });
  const server = http.createServer((req, res) => res.end('ok'));
  wall.attach(server);
  const port = await listen(server);
  try {
    for (const accept of ["*/*' OR '1'='1", 'text/html, <script>alert(1)</script>', '*/*; $(id)', 'application/json, ${jndi:ldap://x.example/a}']) {
      assert.equal((await request(port, { headers: { accept } })).status, 403, accept);
    }
  } finally { wall.close(); await close(server); }
});

test('Referer and Origin from private addresses are ordinary; payloads in them are not', async () => {
  const wall = ironwall({ sensitivity: 'paranoid', log: false, rateLimit: false, csrf: false });
  const server = http.createServer((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(wall.info(req))); });
  wall.attach(server);
  const port = await listen(server);
  try {
    // Where a browser came from: an intranet page, a development server, an internal wiki.
    for (const headers of [
      { referer: 'http://localhost:5173/' },
      { referer: 'http://192.168.1.20/wiki/Project_Plan' },
      { referer: 'https://intranet.corp/links?page=2', origin: 'https://intranet.corp' },
      { origin: 'http://127.0.0.1:3000' },
      { referer: 'http://10.0.0.5:8080/dashboard' }
    ]) {
      const r = await request(port, { path: '/api/items', headers });
      assert.equal(r.status, 200, JSON.stringify(headers));
      assert.equal(r.json.score, 0, JSON.stringify(headers));
    }
    // The same address as a request parameter is a possible fetch target, and still counts.
    assert.equal((await request(port, { path: '/api/fetch?url=' + encodeURIComponent('http://127.0.0.1:8080/admin') })).status, 403);
    // And these two headers are still read for everything else.
    for (const headers of [
      { referer: "http://localhost/search?q=' OR '1'='1" },
      { referer: 'http://169.254.169.254/latest/meta-data/iam/' },
      { referer: 'https://example.com/<script>alert(1)</script>' },
      { origin: 'https://x.oastify.com' }
    ]) {
      assert.equal((await request(port, { path: '/api/items', headers })).status, 403, JSON.stringify(headers));
    }
  } finally { wall.close(); await close(server); }
});

// What analytics tools, consent banners, load balancers and web frameworks store in cookies.
const COOKIES = {
  ga: '_ga=GA1.2.1234567890.1734400000; _ga_ABCDEF1234=GS1.1.1734400000.3.1.1734400500.60.0.0; _gid=GA1.2.987654321.1734400000; _gat_gtag_UA_12345_1=1; _gcl_au=1.1.1234567890.1734400000',
  facebook: '_fbp=fb.1.1734400000000.1234567890; _fbc=fb.1.1734400000000.IwAR0abcDEFghiJKLmnoPQRstuVWXyz1234567890',
  hubspot: '__hstc=123456789.0a1b2c3d4e5f60718293a4b5c6d7e8f9.1734400000000.1734400000000.1734400000000.1; hubspotutk=0a1b2c3d4e5f60718293a4b5c6d7e8f9; __hssc=123456789.1.1734400000000; __hssrc=1',
  mixpanel: 'mp_0123456789abcdef0123456789abcdef_mixpanel=%7B%22distinct_id%22%3A%20%22%24device%3A193c8a1b2c3d4e-0a1b2c3d4e5f6-26011851-1fa400-193c8a1b2c3d4f%22%2C%22%24device_id%22%3A%20%22193c8a1b2c3d4e-0a1b2c3d4e5f6-26011851-1fa400-193c8a1b2c3d4f%22%2C%22%24initial_referrer%22%3A%20%22%24direct%22%2C%22%24initial_referring_domain%22%3A%20%22%24direct%22%2C%22__mps%22%3A%20%7B%7D%2C%22__mpso%22%3A%20%7B%22%24initial_referrer%22%3A%20%22%24direct%22%7D%7D',
  onetrust: 'OptanonConsent=isGpcEnabled=0&datestamp=Thu+Dec+17+2026+10%3A00%3A00+GMT%2B0400+(Gulf+Standard+Time)&version=202411.1.0&browserGpcFlag=0&isIABGlobal=false&hosts=&consentId=0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9&interactionCount=1&landingPath=NotLandingPage&groups=C0001%3A1%2CC0002%3A1%2CC0003%3A1%2CC0004%3A0&AwaitingReconsent=false; OptanonAlertBoxClosed=2026-12-17T06:00:00.000Z',
  cloudflare: '__cf_bm=Zk1xY2J3d0x5a0h6.Rk9PQkFS-1734400000-1.0.1.1-abcDEFghiJKLmnoPQRstuVWXyz0123456789_-abcDEFghiJKLmnoPQRstuVWXyz; cf_clearance=abcDEF123-1734400000-1.2.1.1-xyz_ABC.def',
  aws: 'AWSALB=H4sIAAAAAAAA/6tWKkktLlGyUlAqS8wpTtVRKi1OLYrPTFGyMjQxNzE0MbEwMjY0NDQxqgUA+J8GkSwAAAA=; AWSALBCORS=H4sIAAAAAAAA/6tWKkktLlGyUlAqS8wpTtVRKi1OLYrPTFGyMjQxNzE0MbEwMjY0NDQxqgUA+J8GkSwAAAA=',
  express: 'connect.sid=s%3AkJ9mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG.hI0jK2lM4nO6pQ8rS0tU2vW4xY6zA8bC0dE2fG4hI6j',
  laravel: 'XSRF-TOKEN=eyJpdiI6IkJ1ZXlqWUt0ZmJ3PT0iLCJ2YWx1ZSI6IlRZc0ZCQ1wvdkVpXC9nPT0iLCJtYWMiOiI5ZGE1In0%3D; laravel_session=eyJpdiI6InhGMk5zZmdrPT0iLCJ2YWx1ZSI6IkFCQ0RFRkdISUpLTE1OTz0iLCJtYWMiOiJhYmNkZWYifQ%3D%3D',
  java: 'JSESSIONID=0A1B2C3D4E5F60718293A4B5C6D7E8F9.node1; SERVERID=app-3|Z2FtZQ|Z2FtZQ',
  php: 'PHPSESSID=0a1b2c3d4e5f60718293a4b5c6; wordpress_test_cookie=WP%20Cookie%20check; wp-settings-time-1=1734400000',
  django: 'csrftoken=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz01; sessionid=0a1b2c3d4e5f60718293a4b5c6d7e8f9',
  jwt: 'access_token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImFiYzEyMyJ9.eyJzdWIiOiJ1c2VyXzEyMyIsImV4cCI6MTczNDQwMzYwMH0.c2lnbmF0dXJlLXBsYWNlaG9sZGVyLW5vdC1yZWFs',
  segment: 'ajs_anonymous_id=%220a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9%22; ajs_user_id=%22user_12345%22; ajs_user_traits=%7B%22email%22%3A%22jo%40example.com%22%2C%22plan%22%3A%22pro%22%7D',
  intercom: 'intercom-id-abc123=0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9; intercom-session-abc123=; intercom-device-id-abc123=0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9',
  shop: 'cart=%7B%22items%22%3A%5B%7B%22id%22%3A%22SKU-1001%22%2C%22qty%22%3A2%7D%5D%2C%22currency%22%3A%22AED%22%7D; locale=en-AE; tz=Asia%2FDubai; recently_viewed=1001%2C1002%2C1003; utm=source%3Dgoogle%26medium%3Dcpc%26campaign%3Dwinter-sale',
  amplitude: 'amp_abc123=AbCdEfGhIjKlMnOp...1icu0r1q2.1icu0r1q3.0.0.0; AMP_MKTG_abc123=JTdCJTIycmVmZXJyZXIlMjIlM0ElMjJodHRwcyUzQSUyRiUyRnd3dy5nb29nbGUuY29tJTJGJTIyJTdE',
  stripe: '__stripe_mid=0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9a1b2c3; __stripe_sid=1a2b3c4d-5e6f-7081-92a3-b4c5d6e7f8091a2b3c',
  misc: 'theme=dark; sidebar=collapsed; lang=ar; currency=AED; last_visit=2026-12-17T06%3A00%3A00%2B04%3A00; ab_test=variant_b%3Bexp%3D42; return_to=%2Faccount%2Forders%3Fpage%3D2; remember_me=1; viewport=1920x1080'
};

test('cookies set by common tools and frameworks carry no score', async () => {
  for (const sensitivity of ['strict', 'paranoid']) {
    const events = [];
    const wall = ironwall({ sensitivity, log: (e) => events.push(e), rateLimit: false });
    const server = http.createServer((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(wall.info(req))); });
    wall.attach(server);
    const port = await listen(server);
    try {
      const sets = Object.assign({ 'all of them together': Object.values(COOKIES).join('; ') }, COOKIES);
      for (const name of Object.keys(sets)) {
        const r = await request(port, { headers: { cookie: sets[name] } });
        assert.equal(r.status, 200, sensitivity + ' ' + name + ': ' + JSON.stringify(events.slice(-1)));
        assert.equal(r.json.score, 0, sensitivity + ' ' + name);
      }
    } finally { wall.close(); await close(server); }
  }
});
