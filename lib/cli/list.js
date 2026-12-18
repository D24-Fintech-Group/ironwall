'use strict';

/**
 * Commands of the `ironwall` executable that live outside bin/ironwall.js, one file each.
 * A command is { name, summary, usage, run(args, io) } where
 *   args  the arguments after the command name
 *   io    { json: boolean, out(text), err(text), cwd }
 * and `run` returns the process exit code (or a promise of it).
 */
module.exports = [
  require('./apply'),
  require('./coverage'),
  require('./decisions'),
  require('./gate'),
  require('./report')
];
