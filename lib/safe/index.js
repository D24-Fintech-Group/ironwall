'use strict';

/**
 * The helpers the application calls itself, where the firewall cannot see the value any more:
 * escaping for a sink (lib/safe/escape.js), merging and parsing without prototype pollution
 * (lib/safe/merge.js) and starting a program without a shell (lib/safe/exec.js).
 *
 *   const { safe } = wall.rasp;          // or require('ironwall/lib/safe')
 *   safe.shellArg(name);
 *   safe.safeMerge(user, req.body);
 *   await safe.run('convert', [input, output]);
 */

const escape = require('./escape');
const merge = require('./merge');

module.exports = {
  shellArg: escape.shellArg,
  pathSegment: escape.pathSegment,
  sqlIdentifier: escape.sqlIdentifier,
  htmlAttr: escape.htmlAttr,
  ldapFilter: escape.ldapFilter,
  ldapDn: escape.ldapDn,
  xpath: escape.xpath,
  csvCell: escape.csvCell,
  luceneQuery: escape.luceneQuery,
  safeMerge: merge.safeMerge,
  safeAssign: merge.safeAssign,
  safeSet: merge.safeSet,
  safeJson: merge.safeJson,
  isUnsafeKey: merge.isUnsafeKey,
  // exec pulls in the guard, so it is loaded when it is first used.
  get run() { return require('./exec').run; },
  get runSync() { return require('./exec').runSync; }
};
