'use strict';

/**
 * File-path protection.
 *
 * safePath() is the helper to use wherever a file name comes from a request:
 * it returns an absolute path that is guaranteed to stay inside the base
 * directory, or throws.
 *
 * protectFs() is the safety net for code that does not use the helper: it wraps
 * the fs functions and stops a file operation whose path was steered out of its
 * directory by a value from the current request.
 */

const path = require('path');
const { inputsOf } = require('./inputs');
const { IronwallError, activeContext } = require('../guard');
const { sinkFinding } = require('./finding');
const { trimEnd } = require('../util');

const WIN_DEVICE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

/**
 * Resolve `userPath` inside `base`.
 * @param {string} base directory the result must stay in
 * @param {string} userPath untrusted relative path
 * @param {object} [opts] { realpath: true } also resolves symbolic links and re-checks
 * @returns {string} absolute path inside `base`
 * @throws {IronwallError}
 */
function safePath(base, userPath, opts) {
  if (typeof base !== 'string' || base.length === 0) throw new TypeError('ironwall: safePath() needs a base directory');
  if (typeof userPath !== 'string') throw new IronwallError('path.invalid', 'Invalid path');
  if (userPath.indexOf('\0') !== -1) throw new IronwallError('path.null-byte', 'Invalid path');
  // Accept either separator from the client, whatever the server's platform is.
  const candidate = userPath.replace(/\\/g, '/');
  if (candidate.startsWith('/') || /^[a-zA-Z]:/.test(candidate) || candidate.startsWith('~')) throw new IronwallError('path.absolute', 'Invalid path');
  const segments = candidate.split('/');
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (seg === '..') throw new IronwallError('path.traversal', 'Invalid path');
    // Names that Windows resolves to devices or alternate data streams, on any drive and in any directory.
    if (seg.indexOf(':') !== -1 || WIN_DEVICE.test(seg) || /[. ]$/.test(seg) && seg !== '.') throw new IronwallError('path.reserved-name', 'Invalid path');
  }
  const root = path.resolve(base);
  const target = path.resolve(root, candidate);
  if (target !== root && !target.startsWith(root.endsWith(path.sep) ? root : root + path.sep)) throw new IronwallError('path.traversal', 'Invalid path');
  if (opts && opts.realpath) {
    const fs = require('fs');
    const realRoot = fs.realpathSync(root);
    // Resolve the deepest part of the target that exists; the rest cannot contain links yet.
    let probe = target;
    let real = null;
    for (;;) {
      try { real = fs.realpathSync(probe); break; } catch (e) {
        const parent = path.dirname(probe);
        if (parent === probe) break;
        probe = parent;
      }
    }
    if (real !== null && real !== realRoot && !real.startsWith(realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep)) throw new IronwallError('path.symlink-escape', 'Invalid path');
  }
  return target;
}

function normalizePosix(p) {
  return path.posix.normalize(p.replace(/\\/g, '/'));
}

/**
 * Request values that try to leave a directory, prepared for comparison.
 * @returns {Array<{value: string, tail: string|null, absolute: string|null}>}
 */
function riskyInputs(idx) {
  if (idx.risky !== undefined && idx.riskyCount === idx.list.length) return idx.risky;
  const out = idx.risky === undefined ? [] : idx.risky;
  for (let i = idx.riskyCount || 0; i < idx.list.length; i++) {
    const v = idx.list[i];
    // A value that is skipped here is never examined again, and the fall-through rule is only
    // recorded, never blocked: padding "./" to 4 KB used to buy an escape for free. Everything
    // below this line is linear, so the cap only has to stop an absurd value.
    if (v.length > 65536) continue;
    const slashed = v.replace(/\\/g, '/');
    if (slashed.indexOf('..') !== -1) {
      // "....//" style values turn into "../" once a naive filter has removed "../" from them.
      const variants = [slashed];
      if (slashed.indexOf('...') !== -1) variants.push(slashed.replace(/\.\.\//g, ''));
      for (const cand of variants) {
        const norm = path.posix.normalize(cand);
        if (norm === '..' || norm.startsWith('../')) {
          const tail = trimEnd(norm.replace(/^(?:\.\.\/)+/, ''), '/');
          if (tail.length > 0 && tail !== '..') out.push({ value: v, tail, absolute: null });
        }
      }
    }
    if (slashed.startsWith('/') || /^[a-z]:\//.test(slashed)) {
      const norm = trimEnd(path.posix.normalize(slashed), '/');
      if (norm.length > 1) out.push({ value: v, tail: null, absolute: norm });
    }
  }
  idx.risky = out;
  idx.riskyCount = idx.list.length;
  return out;
}

/** The path an fs call was given, absolute and in one shape, or null when it is not a path at all. */
function resolveTarget(target) {
  let p = target;
  if (typeof p !== 'string') {
    if (Buffer.isBuffer(p)) p = p.toString('utf8');
    else if (p instanceof URL) { try { p = require('url').fileURLToPath(p); } catch (_) { return null; } } else return null;
  }
  return normalizePosix(path.resolve(p)).toLowerCase();
}

/** @returns {string|null} the request value that steers the path, or null */
function findPathEscape(target, idx) {
  const risky = riskyInputs(idx);
  if (risky.length === 0) return null;
  const resolved = resolveTarget(target);
  if (resolved === null) return null;
  // Where the value has to appear in the path for it to have steered it.
  //
  // A value that climbs out of its directory ("../../etc/passwd") is followed wherever it lands,
  // because the application routinely adds a prefix and a suffix of its own:
  // path.join(TEMPLATES, name + '.html') with name="../../config/secrets" reads
  // /app/config/secrets.html, which ends with neither the value nor the tail.
  //
  // An absolute value is only followed at the two ends: a request path such as "/dashboard" is not
  // a file path, and /srv/app/views/dashboard.html merely contains it.
  for (let i = 0; i < risky.length; i++) {
    const r = risky[i];
    if (r.tail !== null) {
      if (resolved === '/' + r.tail || resolved.indexOf('/' + r.tail) !== -1) return r.value;
    } else if (resolved === r.absolute || resolved.startsWith(r.absolute) || resolved.endsWith(r.absolute) ||
      resolved.replace(/^[a-z]:/, '') === r.absolute) return r.value;
  }
  return null;
}

/** Options of the last protectFs() call: the fs module is process-wide, so they are too. */
let OPTS = { monitor: false, allow: null, roots: null };

const CONTROL = /[\u0000-\u001f\u007f]/g;

/** The folders an application serving a request has any business reading from or writing to. */
function defaultRoots() {
  const out = [process.cwd()];
  if (require.main && require.main.filename) out.push(path.dirname(require.main.filename));
  out.push(require('os').tmpdir());
  out.push(path.dirname(process.execPath));
  return out;
}

function normalizeDirs(list) {
  const out = [];
  for (const d of list) {
    if (typeof d !== 'string' || d.length === 0) continue;
    const n = trimEnd(normalizePosix(path.resolve(d)).toLowerCase(), '/');
    if (n.length !== 0 && out.indexOf(n) === -1) out.push(n);
  }
  return out;
}

function inside(dirs, resolved) {
  for (let i = 0; i < dirs.length; i++) {
    const prefix = dirs[i];
    if (resolved === prefix || resolved.startsWith(prefix + '/')) return true;
  }
  return false;
}

/** Is the path inside one of the directories the application exempted? */
function allowed(target) {
  const resolved = resolveTarget(target);
  if (resolved === null) return false;
  const allow = OPTS.allow;
  for (let i = 0; i < allow.length; i++) {
    const prefix = allow[i];
    if (resolved === prefix || resolved.startsWith(prefix + '/')) return true;
  }
  return false;
}

function inspect(target) {
  const active = activeContext();
  if (active === null) return null;
  const guard = active.guard;
  let culprit = null;
  try {
    culprit = findPathEscape(target, inputsOf(active.ctx));
    if (culprit !== null && OPTS.allow !== null && allowed(target)) return null;
  } catch (e) { guard._internalError(e, 'fs'); return null; }
  if (culprit === null) {
    // No request value steers this path, but the application is reaching outside the folders it
    // works in while serving a request. That is how a web shell reads /etc or writes to a
    // served directory; it is also what a perfectly ordinary application does when it reads a
    // certificate, so it is recorded and the team decides (rasp.fs.roots).
    if (OPTS.roots === null) return null;
    const resolved = resolveTarget(target);
    if (resolved === null || inside(OPTS.roots, resolved)) return null;
    return sinkFinding(guard, active.ctx, 'path.outside-app-root', 'file access outside the application folders: ' + resolved.slice(0, 100), 0);
  }
  const detail = 'request value steers a file path: ' + culprit.slice(0, 100);
  // In monitor mode the finding is reported and the request is answered as the application wrote it.
  if (OPTS.monitor) { guard._report(active.ctx, { id: 'path.traversal', status: 0, strikes: 0, detail: detail.replace(CONTROL, ' ').slice(0, 160) }, false); return null; }
  return guard._sinkViolation('path.traversal', detail, 5, active.ctx) ? new IronwallError('path.traversal') : null;
}

const PATCHED = Symbol.for('ironwall.fs');
const ONE_PATH = ['readFile', 'createReadStream', 'open', 'readdir', 'opendir', 'writeFile', 'appendFile', 'createWriteStream', 'unlink', 'rm', 'rmdir', 'mkdir', 'stat', 'lstat', 'access', 'truncate', 'readlink', 'chmod', 'chown', 'utimes',
  // These take a path like the rest and were simply missing: fs.globSync(req.query.p) reached
  // the file system with nothing in the way.
  'realpath', 'glob', 'mkdtemp', 'statfs'];
const TWO_PATHS = ['rename', 'copyFile', 'link', 'symlink', 'cp'];
const STREAMS = new Set(['createReadStream', 'createWriteStream']);

/**
 * Guard the fs module. The firewall calls it when it is created (`runtime`); call it again only
 * to pass options.
 * @param {object} guard
 * @param {object} [opts] { mode: 'block' | 'monitor', allow: string[], roots: string[]|false }
 *   `allow`: directories whose paths are never checked.
 *   `roots`: the folders the application works in; access outside them during a request is
 *   recorded under path.outside-app-root. Defaults to the working directory, the main script's
 *   directory, the temporary directory and the Node installation; `false` switches the check off.
 */
function protectFs(guard, opts) {
  guard._enableRasp();
  // The last call decides, so that a second protectFs() can widen or narrow what is checked.
  const o = opts !== null && opts !== undefined && typeof opts === 'object' ? opts : {};
  const dirs = Array.isArray(o.allow) ? normalizeDirs(o.allow) : [];
  const roots = o.roots === false ? null : normalizeDirs(Array.isArray(o.roots) ? o.roots : defaultRoots());
  OPTS = { monitor: o.mode === 'monitor', allow: dirs.length > 0 ? dirs : null, roots: roots !== null && roots.length !== 0 ? roots : null };
  const fs = require('fs');
  if (fs[PATCHED]) return fs;
  Object.defineProperty(fs, PATCHED, { value: true, enumerable: false, configurable: true });

  const patch = (obj, name, count, style) => {
    const orig = obj[name];
    if (typeof orig !== 'function') return;
    const wrapped = function () {
      let err = inspect(arguments[0]);
      if (err === null && count === 2) err = inspect(arguments[1]);
      if (err !== null) {
        if (style === 'promise') return Promise.reject(err);
        const last = arguments[arguments.length - 1];
        if (style === 'callback' && typeof last === 'function') { process.nextTick(last, err); return undefined; }
        throw err;
      }
      return orig.apply(this, arguments);
    };
    Object.defineProperty(wrapped, 'name', { value: name });
    for (const key of Reflect.ownKeys(orig)) {
      if (key === 'name' || key === 'length' || key === 'prototype') continue;
      try { Object.defineProperty(wrapped, key, Object.getOwnPropertyDescriptor(orig, key)); } catch (_) { /* not copyable */ }
    }
    try { obj[name] = wrapped; } catch (_) { /* read-only export */ }
  };

  for (const name of ONE_PATH) {
    patch(fs, name, 1, STREAMS.has(name) ? 'sync' : 'callback');
    patch(fs, name + 'Sync', 1, 'sync');
    if (fs.promises) patch(fs.promises, name, 1, 'promise');
  }
  for (const name of TWO_PATHS) {
    patch(fs, name, 2, 'callback');
    patch(fs, name + 'Sync', 2, 'sync');
    if (fs.promises) patch(fs.promises, name, 2, 'promise');
  }
  patch(fs, 'existsSync', 1, 'sync');
  try { require('module').syncBuiltinESMExports(); } catch (_) { /* older runtime */ }
  return fs;
}

module.exports = { safePath, protectFs, findPathEscape, defaultRoots };
