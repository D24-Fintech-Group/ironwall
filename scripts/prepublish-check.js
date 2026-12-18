#!/usr/bin/env node
'use strict';

/**
 * Runs before `npm publish` (never on install). Refuses to publish a package that is not ready:
 * a placeholder repository address, runtime dependencies, install scripts, a changelog without
 * this version, or a missing licence.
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

if (problems.length > 0) {
  console.error('Not ready to publish:');
  for (const p of problems) console.error('  - ' + p);
  process.exit(1);
}
console.log('prepublish check passed: ' + pkg.name + '@' + pkg.version);
