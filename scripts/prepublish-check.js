#!/usr/bin/env node
'use strict';

/**
 * Runs before `npm publish` (never on install). Refuses to publish a package that is not ready:
 * a placeholder repository address, runtime dependencies, install scripts, a changelog without
 * this version, a missing licence, or source that reads as generated rather than written.
 */

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const problems = [];

// A repository address is optional metadata; a placeholder one is a mistake, wherever it is.
const repoUrl = pkg.repository && pkg.repository.url ? pkg.repository.url : '';
if (repoUrl.includes('YOUR_GITHUB_USERNAME')) {
  problems.push('package.json still has the placeholder repository address. Run: node scripts/set-repo.js <github-user-or-org>');
}
for (const file of ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md']) {
  const full = path.join(ROOT, file);
  if (fs.existsSync(full) && fs.readFileSync(full, 'utf8').includes('YOUR_GITHUB_USERNAME')) {
    problems.push(file + ' still names the placeholder repository. Run: node scripts/set-repo.js <github-user-or-org>');
  }
}
if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
  problems.push('ironwall has no runtime dependencies; found: ' + Object.keys(pkg.dependencies).join(', '));
}
for (const hook of ['preinstall', 'install', 'postinstall']) {
  if (pkg.scripts && pkg.scripts[hook]) problems.push('install script "' + hook + '" must not exist: installing ironwall runs no code');
}
if (!fs.existsSync(path.join(ROOT, 'LICENSE'))) problems.push('LICENSE is missing');
const changelog = fs.existsSync(path.join(ROOT, 'CHANGELOG.md')) ? fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8') : '';
if (!changelog.includes('## ' + pkg.version) && !changelog.includes('## [' + pkg.version + ']')) {
  problems.push('CHANGELOG.md has no entry for version ' + pkg.version);
}
const version = require(path.join(ROOT, 'index.js')).version;
if (version !== pkg.version) problems.push('index.js reports version ' + version + ' but package.json says ' + pkg.version);

// Nothing shipped may read as minified or encoded. A single long line or a base64 blob is how a
// supply-chain scanner tells generated code from written code, and a reader cannot audit either.
// A long line is normal in a rule file: some patterns are long. A file whose *average* line is
// long is not written code, and 4 kB on one line is nobody's regex.
const MAX_LINE = 4000;
const MAX_MEAN_LINE = 200;
const BLOB = /[A-Za-z0-9+/]{200,}={0,2}/;
function sources(dir, out) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) sources(full, out);
    else if (entry.name.endsWith('.js') || entry.name.endsWith('.mjs')) out.push(full);
  }
  return out;
}
for (const file of sources(path.join(ROOT, 'lib'), [path.join(ROOT, 'index.js'), path.join(ROOT, 'index.mjs')])) {
  const text = fs.readFileSync(file, 'utf8');
  const rel = path.relative(ROOT, file);
  const lines = text.split('\n');
  let longest = 0;
  for (const line of lines) if (line.length > longest) longest = line.length;
  const mean = text.length / lines.length;
  if (longest > MAX_LINE) problems.push(rel + ' has a line of ' + longest + ' characters; shipped source is read by people and by scanners');
  if (mean > MAX_MEAN_LINE) problems.push(rel + ' averages ' + mean.toFixed(0) + ' characters a line and reads as generated, not written');
  const blob = BLOB.exec(text);
  if (blob !== null) problems.push(rel + ' carries an encoded blob (' + blob[0].length + ' characters); ship data as readable JSON instead');
}

if (problems.length > 0) {
  console.error('Not ready to publish:');
  for (const p of problems) console.error('  - ' + p);
  process.exit(1);
}
console.log('prepublish check passed: ' + pkg.name + '@' + pkg.version);
