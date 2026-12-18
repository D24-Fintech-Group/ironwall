'use strict';

/**
 * ironwall coverage: the coverage score and the table per route of the firewall this
 * project's options describe. Nothing is started and no request is made.
 */

const { openWall, flags, readRoutes } = require('./config-file');
const { table } = require('../core/coverage');

module.exports = {
  name: 'coverage',
  summary: 'coverage score and protections per route',
  usage: 'coverage [--routes <file>] [--json]',
  async run(args, io) {
    const f = flags(args, { '--routes': 'string' });
    if (f.error !== '' || f.rest.length !== 0) { io.err('ironwall coverage: ' + (f.error || 'unexpected argument ' + f.rest[0])); return 2; }
    let opened = null;
    try {
      opened = await openWall(io);
      const cov = opened.reporting.coverage(f.values.routes === undefined ? undefined : { discovery: readRoutes(io.cwd, f.values.routes) });
      if (io.json) io.out(JSON.stringify(Object.assign({ config: opened.file }, cov), null, 2));
      else {
        io.out(table(cov));
        io.out('  options: ' + (opened.file === null ? 'defaults (no ironwall.config file here)' : opened.file));
      }
      return 0;
    } catch (e) {
      io.err('ironwall coverage: ' + (e && e.message ? e.message : String(e)));
      return 2;
    } finally {
      if (opened !== null) opened.wall.close();
    }
  }
};
