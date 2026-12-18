#!/usr/bin/env node
'use strict';

/**
 * Point the project at your GitHub repository (and, optionally, at a scoped npm name).
 *
 *   node scripts/set-repo.js <github-user-or-org>[/<repository>] [--scope @your-npm-scope]
 *
 * Replaces the YOUR_GITHUB_USERNAME placeholder in package.json and in the documentation.
 * With --scope the npm package is renamed to "@your-npm-scope/ironwall", for the case that
 * the unscoped name is not available on npm. The install, require and import lines in the
 * documentation, the examples and the type tests are rewritten to match.
 */

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const PLACEHOLDER = 'YOUR_GITHUB_USERNAME';
const args = process.argv.slice(2);
const scopeAt = args.indexOf('--scope');
const scope = scopeAt !== -1 ? args[scopeAt + 1] : null;
const target = args.find((a, i) => !a.startsWith('--') && (scopeAt === -1 || i !== scopeAt + 1));

if (!target || !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\/[A-Za-z0-9._-]{1,100})?$/.test(target)) {
  console.error('usage: node scripts/set-repo.js <github-user-or-org>[/<repository>] [--scope @your-npm-scope]');
  process.exit(2);
}
if (scope !== null && !/^@[a-z0-9][a-z0-9._-]*$/.test(scope || '')) {
  console.error('--scope needs an npm scope such as @acme');
  process.exit(2);
}
const [owner, repo = 'ironwall'] = target.split('/');

function walk(dir, out) {
  for (const name of fs.readdirSync(dir)) {
    if (name === 'node_modules' || name === '.git') continue;
    const full = path.join(dir, name);
    const st = fs.statSync(full);
    if (st.isDirectory()) walk(full, out);
    else if (/\.(?:md|json|yml|yaml)$/.test(name)) out.push(full);
  }
  return out;
}

let changed = 0;
for (const file of walk(ROOT, [])) {
  if (path.basename(file) === 'package-lock.json') continue;
  const before = fs.readFileSync(file, 'utf8');
  let after = before.split(PLACEHOLDER + '/ironwall').join(owner + '/' + repo).split(PLACEHOLDER).join(owner);
  if (after !== before) { fs.writeFileSync(file, after); changed++; console.log('updated ' + path.relative(ROOT, file)); }
}

// The three address fields are left out of package.json until there is a repository to name.
{
  const pkgPath = path.join(ROOT, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const base = 'https://github.com/' + owner + '/' + repo;
  const ordered = {};
  for (const key of Object.keys(pkg)) {
    ordered[key] = pkg[key];
    if (key === 'author') {
      ordered.homepage = base + '#readme';
      ordered.repository = { type: 'git', url: 'git+' + base + '.git' };
      ordered.bugs = { url: base + '/issues' };
    }
  }
  delete ordered.main;
  ordered.main = pkg.main;
  fs.writeFileSync(pkgPath, JSON.stringify(ordered, null, 2) + '\n');
  console.log('package.json now names ' + base);
}

if (scope !== null) {
  const pkgPath = path.join(ROOT, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const old = pkg.name;
  if (old !== 'ironwall') {
    console.error('the package is already named ' + old + '; --scope only renames the unscoped name');
    process.exit(2);
  }
  const name = scope + '/ironwall';
  pkg.name = name;
  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n');
  console.log('package renamed: ' + old + ' -> ' + name);

  // The install, require and import lines in the documentation, the examples and the type tests.
  // The command itself stays "ironwall"; "npx" needs the package name to find it.
  const rules = [
    [/require\('ironwall'\)/g, 'require(\'' + name + '\')'],
    [/from 'ironwall'/g, 'from \'' + name + '\''],
    [/npm install ironwall\b(?![-.\/])/g, 'npm install ' + name],
    [/npx ironwall\b/g, 'npx ' + name],
    [/npm view ironwall\b/g, 'npm view ' + name],
    [/npmjs\.com\/package\/ironwall\b/g, 'npmjs.com/package/' + name],
    [/npm\/v\/ironwall\.svg/g, 'npm/v/' + name + '.svg']
  ];
  const sources = [];
  const collect = (dir, pattern) => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir)) {
      const full = path.join(dir, entry);
      if (fs.statSync(full).isFile() && pattern.test(entry)) sources.push(full);
    }
  };
  collect(ROOT, /\.md$/);
  collect(path.join(ROOT, 'docs'), /\.md$/);
  collect(path.join(ROOT, 'examples'), /\.(?:md|js)$/);
  collect(path.join(ROOT, 'test', 'types'), /\.(?:cts|mts)$/);
  let renamed = 0;
  for (const file of sources) {
    const before = fs.readFileSync(file, 'utf8');
    let after = before;
    for (const [pattern, replacement] of rules) after = after.replace(pattern, replacement);
    if (after !== before) { fs.writeFileSync(file, after); renamed++; }
  }
  console.log('install, require and import lines updated in ' + renamed + ' files');
}

console.log(changed === 0 && scope === null ? 'nothing to change (placeholder not found)' : 'done: repository is https://github.com/' + owner + '/' + repo);
