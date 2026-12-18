'use strict';

/**
 * Checks that do not need a running application: the runtime ("doctor") and
 * the project's dependency lockfile ("audit"). Both work offline. They do not
 * replace `npm audit`, which knows the published advisories.
 */

const fs = require('fs');
const path = require('path');

// Lowest release of each supported line that contains the security fixes published up to the
// date below. Checked against nodejs.org when this file was written; newer releases may exist.
const NODE_BASELINE = { asOf: '2026-12-17', lines: { 22: [22, 24, 0], 24: [24, 24, 0], 26: [26, 15, 0] } };

// Date the Cloudflare ranges in lib/ip.js were last verified against cloudflare.com/ips.
const { CLOUDFLARE_AS_OF } = require('./ip');

// Past this, a snapshot that ships in a package is a statement about the past, and says so.
const STALE_DAYS = 120;

function cmp(a, b) { for (let i = 0; i < 3; i++) { if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1; } return 0; }

function daysSince(iso, now) { return Math.floor((now - Date.parse(iso + 'T00:00:00Z')) / 86400000); }

/**
 * @param {number} [nowMs] the moment to date the built-in snapshots against; defaults to now
 * @returns {Array<{level: 'ok'|'warn'|'fail', check: string, detail: string}>}
 */
function doctor(nowMs) {
  const out = [];
  const add = (level, check, detail) => out.push({ level, check, detail });
  const v = process.versions.node.split('.').map(Number);
  const base = NODE_BASELINE.lines[v[0]];
  if (base === undefined) {
    add(v[0] < 22 || v[0] % 2 === 1 ? 'fail' : 'warn', 'Node.js release line', 'v' + process.versions.node + ' is not one of the lines this check knows (' + Object.keys(NODE_BASELINE.lines).join(', ') + '); make sure it still receives security fixes');
  } else if (cmp(v, base) < 0) {
    add('fail', 'Node.js security release', 'v' + process.versions.node + ' is older than v' + base.join('.') + ', which carries the security fixes published up to ' + NODE_BASELINE.asOf + '; update Node.js');
  } else add('ok', 'Node.js security release', 'v' + process.versions.node + ' includes the fixes known on ' + NODE_BASELINE.asOf);

  const now = typeof nowMs === 'number' ? nowMs : Date.now();
  const nodeAge = daysSince(NODE_BASELINE.asOf, now);
  if (nodeAge > STALE_DAYS) add('warn', 'Release baseline age', 'the built-in Node.js release baseline is ' + nodeAge + ' days old; check nodejs.org/en/blog/vulnerability and update ironwall');
  const cfAge = daysSince(CLOUDFLARE_AS_OF, now);
  if (cfAge > STALE_DAYS) add('warn', 'Cloudflare range age', 'the built-in Cloudflare address ranges are ' + cfAge + ' days old; check cloudflare.com/ips and set trustProxy to your own list if they have changed');

  const { pqStatus } = require('./tls');
  const pq = pqStatus();
  add(pq.hybridKeyExchange ? 'ok' : 'warn', 'Post-quantum key exchange', pq.hybridKeyExchange ? 'TLS can negotiate X25519MLKEM768 (OpenSSL ' + pq.openssl + ')' : 'OpenSSL ' + pq.openssl + ' has no ML-KEM groups; TLS key exchange is classical only');

  const env = process.env;
  add(env.NODE_ENV === 'production' ? 'ok' : 'warn', 'NODE_ENV', env.NODE_ENV === 'production' ? 'production' : 'not "production" (' + (env.NODE_ENV || 'unset') + '): many frameworks print stack traces to clients in this mode');
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') add('fail', 'TLS verification', 'NODE_TLS_REJECT_UNAUTHORIZED=0 turns off certificate checks for every outbound connection');
  else add('ok', 'TLS verification', 'certificate checks are on');
  const flags = process.execArgv.concat((env.NODE_OPTIONS || '').split(/\s+/).filter(Boolean));
  const has = (re) => flags.some((f) => re.test(f));
  if (has(/^--inspect/)) add('fail', 'Debugger', 'the process was started with an --inspect flag; anyone who can reach the debug port can run code');
  else add('ok', 'Debugger', 'no inspector flag');
  if (has(/^--insecure-http-parser/)) add('fail', 'HTTP parser', '--insecure-http-parser accepts malformed requests that enable request smuggling');
  else add('ok', 'HTTP parser', 'strict');
  if (has(/^--(?:experimental-)?permission/)) add('ok', 'Permission model', 'enabled');
  else add('warn', 'Permission model', 'not enabled; with --permission the process can be denied file-system, child-process and network access it does not need');
  const nodeOptions = (env.NODE_OPTIONS || '').split(/\s+/).filter(Boolean);
  const risky = nodeOptions.filter((f) => /^--experimental-/.test(f) || f === '--no-warnings' || /^--no-warnings=/.test(f) || /^--no-deprecation$/.test(f));
  if (risky.length) add('warn', 'NODE_OPTIONS', risky.join(' ') + ': unfinished features and silenced warnings hide the notices that announce an unsafe API. Set only the flags you need, in the start command');
  else add('ok', 'NODE_OPTIONS', nodeOptions.length ? nodeOptions.join(' ') : 'unset');
  if (typeof process.getuid === 'function') {
    if (process.getuid() === 0) add('warn', 'Process user', 'running as root; a compromise of the application is a compromise of the machine');
    else add('ok', 'Process user', 'not root');
  }
  return out;
}

const REGISTRY = /^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\//;

/**
 * Structural checks on a project's package.json and package-lock.json.
 * @param {string} dir project directory
 * @returns {{findings: Array<{level: string, check: string, detail: string, packages?: string[]}>, packages: number}}
 */
function audit(dir) {
  const findings = [];
  const add = (level, check, detail, packages) => findings.push(packages ? { level, check, detail, packages } : { level, check, detail });
  const read = (name) => { try { return JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8')); } catch (_) { return null; } };
  const pkg = read('package.json');
  if (pkg === null) { add('fail', 'package.json', 'no readable package.json in ' + dir); return { findings, packages: 0 }; }

  // A file anyone on the machine can rewrite decides what the next install runs.
  const writable = [];
  for (const name of ['package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'npm-shrinkwrap.json']) {
    try {
      const st = fs.statSync(path.join(dir, name));
      if (st.isFile() && (st.mode & 0o002) !== 0) writable.push(name);
    } catch (_) { /* not there */ }
  }
  if (writable.length) add('fail', 'File permissions', 'world-writable: any local user can add a dependency or an install script', writable);

  const loose = [];
  const remote = [];
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    for (const [name, range] of Object.entries(pkg[field] || {})) {
      const r = String(range);
      if (r === '*' || r === 'latest' || r === 'x' || r === '' || /^>=?\s*\d/.test(r)) loose.push(name + '@' + (r || '(empty)'));
      else if (/^(?:git|github:|https?:|git\+)/.test(r) || /^[\w-]+\/[\w.-]+(?:#.*)?$/.test(r)) remote.push(name + '@' + r);
    }
  }
  if (loose.length) add('warn', 'Unbounded version ranges', 'these accept any future release, including a hijacked one', loose);
  if (remote.length) add('warn', 'Dependencies from outside the registry', 'git and URL dependencies skip registry integrity and provenance checks', remote);

  const lock = read('package-lock.json');
  let count = 0;
  if (lock === null) {
    const other = ['yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'].filter((f) => fs.existsSync(path.join(dir, f)));
    if (other.length) add('warn', 'Lockfile', other.join(', ') + ' found; this check only reads package-lock.json');
    else add('fail', 'Lockfile', 'no lockfile: every install may resolve to different, unreviewed versions. Commit a lockfile and install with "npm ci"');
  } else if (!lock.packages) {
    add('warn', 'Lockfile', 'package-lock.json is in the old version 1 format; regenerate it with a current npm');
  } else {
    const scripts = [];
    const insecure = [];
    const offRegistry = [];
    const noIntegrity = [];
    for (const [key, info] of Object.entries(lock.packages)) {
      if (key === '' || !info || info.link) continue;
      count++;
      const name = key.replace(/^.*node_modules\//, '') + (info.version ? '@' + info.version : '');
      if (info.hasInstallScript) scripts.push(name);
      const resolved = info.resolved;
      if (typeof resolved === 'string') {
        if (resolved.startsWith('http://')) insecure.push(name);
        else if (!REGISTRY.test(resolved)) offRegistry.push(name + ' <- ' + resolved.slice(0, 80));
        if (!info.integrity && /^https?:/.test(resolved)) noIntegrity.push(name);
      }
    }
    add('ok', 'Lockfile', count + ' packages locked');
    if (insecure.length) add('fail', 'Packages fetched over plain HTTP', 'these can be replaced in transit', insecure);
    if (noIntegrity.length) add('fail', 'Packages without an integrity hash', 'their content is not verified at install time', noIntegrity);
    if (offRegistry.length) add('warn', 'Packages resolved outside the public registry', 'check that each source is one you chose', offRegistry);
    if (scripts.length) add('warn', 'Packages that run code at install time', 'install scripts are the usual entry point of supply-chain malware; install with "npm ci --ignore-scripts" and allow only the ones you need', scripts);
  }

  let npmrc = '';
  try { npmrc = fs.readFileSync(path.join(dir, '.npmrc'), 'utf8'); } catch (_) { npmrc = ''; }
  // Line by line: an npmrc setting lives on one line, and a pattern whose \s crosses newlines
  // is both wrong about the format and quadratic on a long file.
  const npmrcLines = npmrc.split('\n');
  if (npmrcLines.some((l) => /^[ \t]*ignore-scripts[ \t]*=[ \t]*true[ \t]*\r?$/.test(l))) add('ok', 'Install scripts', 'disabled in .npmrc');
  else add('warn', 'Install scripts', 'not disabled in .npmrc (ignore-scripts=true)');
  if (npmrcLines.some((l) => /_authToken[ \t]*=[ \t]*(?!\$\{)\S/.test(l))) add('fail', 'Registry token', 'a literal auth token is stored in .npmrc; use an environment variable and keep the file out of version control');
  return { findings, packages: count };
}

module.exports = { doctor, audit, NODE_BASELINE, CLOUDFLARE_AS_OF };
