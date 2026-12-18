'use strict';

const http = require('http');
const ironwall = require('../..');
const { listen, close, echo } = require('./http');

/**
 * Start a protected HTTP server on a free loopback port.
 * @param {object} [options] ironwall options (log defaults to collecting events)
 * @param {Function} [handler] request listener; defaults to an echo of what the application received
 */
async function start(options, handler) {
  const events = [];
  const opts = Object.assign({ log: (e) => events.push(e) }, options);
  const wall = ironwall(opts);
  const server = http.createServer(handler || echo);
  wall.attach(server);
  const port = await listen(server);
  return {
    wall, server, port, events,
    reasons: () => events.filter((e) => e.action === 'block' || e.action === 'monitor').map((e) => e.reason),
    async stop() { await close(server); wall.close(); }
  };
}

/** Deterministic pseudo-random numbers (mulberry32), so that fuzz runs are repeatable. */
function prng(seed) {
  let a = seed >>> 0;
  return function next() {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

module.exports = { start, prng, wait };
