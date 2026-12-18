'use strict';

// Without any setting ironwall already recognises Cloudflare and reads the visitor's address from
// CF-Connecting-IP. This example adds the lock: the server only answers requests that came through the CDN.
// Someone who finds the server's address and connects to it directly is refused,
// and cannot fake a client address with X-Forwarded-For or CF-Connecting-IP.
//
//   ORIGIN_SECRET=<32 random characters> node examples/behind-cloudflare.js
//
// In Cloudflare, add the same secret as a request header under Rules > Transform Rules >
// Modify Request Header (header name x-origin-auth).

const http = require('node:http');
const ironwall = require('ironwall');

const wall = ironwall({
  trustProxy: 'cloudflare',                       // believe CF-Connecting-IP, only from Cloudflare's addresses
  requireProxy: true,                             // refuse requests that did not arrive through Cloudflare
  domains: 'example.com, www.example.com',        // refuse other Host values (421), and name the site everywhere else
  originSecret: process.env.ORIGIN_SECRET ? { header: 'x-origin-auth', value: process.env.ORIGIN_SECRET } : undefined
});

// Another CDN or load balancer: list its address ranges and the header it uses.
//   ironwall({ trustProxy: ['203.0.113.0/24', '2001:db8::/32'], clientIpHeader: 'x-forwarded-for', requireProxy: true })
// A reverse proxy on the same machine (nginx, Caddy):
//   ironwall({ trustProxy: 'loopback' })

const server = http.createServer((req, res) => {
  const info = wall.info(req); // the client address ironwall resolved, and whether it came through the proxy
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify(info));
});

wall.attach(server);
server.listen(Number(process.env.PORT) || 3000, () => {
  console.log('listening on', server.address().port);
  console.log('requests from this machine are allowed (loopback); from any other address that is not Cloudflare they get 403');
});
