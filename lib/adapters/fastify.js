'use strict';

/**
 * Fastify plugin: `fastify.register(wall.fastify)`.
 *
 * The check runs in the onRequest hook, before Fastify parses the body, on the
 * raw Node request. `wall.attach(fastify.server)` is an equivalent alternative
 * that also covers upgrades and connection limits.
 */

function create(guard) {
  const plugin = function ironwallFastify(fastify, options, done) {
    fastify.addHook('onRequest', (request, reply, next) => {
      guard.handle(request.raw, reply.raw, next, {
        // Tell Fastify that the response was written outside its reply object.
        onRefuse: () => { if (typeof reply.hijack === 'function') reply.hijack(); }
      });
    });
    done();
  };
  // The hook has to apply to every route, not only to routes registered inside this plugin's scope.
  plugin[Symbol.for('skip-override')] = true;
  plugin[Symbol.for('fastify.display-name')] = 'ironwall';
  plugin[Symbol.for('plugin-meta')] = { name: 'ironwall' };
  return plugin;
}

module.exports = { create };
