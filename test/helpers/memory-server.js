'use strict';

/**
 * Child process for test/memory.test.js: a protected server that reports its heap size after a
 * forced collection and how many full collections it has run. Started with --expose-gc.
 */

const http = require('http');
const { PerformanceObserver, constants } = require('perf_hooks');
const ironwall = require('../..');

const variant = process.argv[2] || 'ironwall';
const handler = (req, res) => {
  req.on('data', () => {});
  req.on('end', () => { res.setHeader('content-type', 'application/json'); res.end('{"ok":true}'); });
};
const server = http.createServer(handler);
if (variant !== 'baseline') {
  // Limits that count requests per client are off: the whole load comes from one address.
  const wall = ironwall({ log: false, rateLimit: false, authLimit: false, probeLimit: false });
  if (variant === 'guards') { wall.protectDb({ query() {} }); wall.protectShell(); wall.protectFs(); wall.protectOutbound(); }
  wall.attach(server);
}

let fullCollections = 0;
let forced = 0;
new PerformanceObserver((list) => {
  for (const e of list.getEntries()) if (e.detail && e.detail.kind === constants.NODE_PERFORMANCE_GC_MAJOR) fullCollections++;
}).observe({ entryTypes: ['gc'] });

process.on('message', (m) => {
  if (m !== 'stat') return;
  global.gc();
  forced++;
  // The observer reports asynchronously; give it a moment, then report the collections the load itself caused.
  setTimeout(() => process.send({ heap: process.memoryUsage().heapUsed, fullCollections: fullCollections - forced }), 50);
});
server.listen(0, '127.0.0.1', () => process.send({ port: server.address().port }));
