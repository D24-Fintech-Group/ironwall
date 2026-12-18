'use strict';

/**
 * The protection modules that ship in the package, in the order their hooks run: the
 * cheapest and most certain first. A module that is listed is on; it finds out for itself
 * whether the thing it protects is there. ironwall({ <name>: false }) leaves one out.
 */
module.exports = [
  require('../modules/real'),
  require('../modules/auth'),
  require('../modules/web'),
  require('../modules/api'),
  require('../modules/agentguard'),
  require('../modules/learn'),
  require('../modules/obs'),
  require('../modules/report')
];
