'use strict';

// The shortest useful setup: a plain Node.js server with ironwall attached.
//   node examples/http-server.js
//   curl -i "http://localhost:3000/"
//   curl -i "http://localhost:3000/?id=1'%20OR%20'1'='1"        -> 403
//   curl -i "http://localhost:3000/.env"                         -> 403
//
// Rate limits, strikes and bans count public addresses. To watch them work from your own machine,
// use ironwall({ privateAddresses: 'limit' }): two attacks ban your address for ten minutes, and
// further connections from it are dropped.

const http = require('node:http');
const ironwall = require('ironwall');

const wall = ironwall(); // mode 'block', sensitivity 'strict'

const server = http.createServer((req, res) => {
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify({ ok: true, path: req.url }));
});

wall.attach(server); // every request, WebSocket upgrades, connection limits, timeouts

wall.on('block', (e) => console.log('blocked', e.reason, 'from', e.ip, 'ref', e.id));
wall.on('ban', (e) => console.log('banned', e.key, 'until', e.until));

server.listen(Number(process.env.PORT) || 3000, () => {
  console.log('listening on http://localhost:' + server.address().port);
});
