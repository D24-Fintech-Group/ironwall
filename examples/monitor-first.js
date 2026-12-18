'use strict';

// Trying ironwall on live traffic: nothing is refused, everything that would have been is reported.
// Run it like this for a few days, look at what fires on your own traffic, then switch to 'block'.
//
//   node examples/monitor-first.js
//   curl "http://localhost:3000/search?q=select%20*%20from%20users%20where%20id=1"    -> 200, and a report

const http = require('node:http');
const ironwall = require('ironwall');

const seen = new Map(); // reason -> { count, example }

const wall = ironwall({
  mode: 'monitor',
  log: false // the events are handled below instead of being printed one by one
});

wall.on('monitor', (e) => {
  const entry = seen.get(e.reason) || { count: 0, example: '' };
  entry.count++;
  if (!entry.example) entry.example = e.method + ' ' + e.url + (e.matches && e.matches[0] ? '   [' + e.matches[0].location + ' ' + e.matches[0].parameter + ']' : '');
  seen.set(e.reason, entry);
});

// A summary every minute: which rules would have refused something, and how often.
const timer = setInterval(() => {
  if (seen.size === 0) return;
  console.log('--- would have been refused in the last minute ---');
  for (const [reason, e] of [...seen].sort((a, b) => b[1].count - a[1].count)) console.log(String(e.count).padStart(6), reason.padEnd(28), e.example);
  seen.clear();
}, 60000);
timer.unref();

// After the trial, typical adjustments look like this:
//   routes: [
//     { path: '/search', rules: { disable: ['sqli.select-from'] } },   // people search for SQL here
//     { path: '/api/posts', allowHtml: true },
//     { path: '/webhooks', mode: 'monitor' }                           // keep watching, never refuse
//   ]

const server = http.createServer((req, res) => res.end('ok\n'));
wall.attach(server);
server.listen(Number(process.env.PORT) || 3000, () => console.log('listening on http://localhost:' + server.address().port + ' (monitor mode)'));
