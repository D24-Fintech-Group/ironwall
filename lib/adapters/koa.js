'use strict';

/**
 * Koa middleware: `app.use(wall.koa())`, registered before body parsers.
 */

function middleware(guard) {
  return function ironwallKoa(ctx, next) {
    return new Promise((resolve, reject) => {
      guard.handle(ctx.req, ctx.res, () => {
        // Called inside the request's async context, so everything downstream inherits it.
        let downstream;
        try { downstream = next(); } catch (e) { reject(e); return; }
        Promise.resolve(downstream).then(resolve, reject);
      }, {
        // The refusal is written to the raw response; Koa must not send its own.
        onRefuse: () => { ctx.respond = false; resolve(); }
      });
    });
  };
}

module.exports = { middleware };
