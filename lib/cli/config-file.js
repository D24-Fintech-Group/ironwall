'use strict';

/**
 * The options file of a project, for the commands that need the firewall an application
 * would build without starting the application: ironwall.config.js, .cjs, .mjs or .json in
 * the working directory, exporting the object the application passes to ironwall().
 */

const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const NAMES = ['ironwall.config.js', 'ironwall.config.cjs', 'ironwall.config.mjs', 'ironwall.config.json'];

function find(cwd) {
  for (const name of NAMES) {
    const file = path.join(cwd, name);
    try { if (fs.statSync(file).isFile()) return file; } catch (_) { /* not there */ }
  }
  return null;
}

function unwrap(file, value) {
  let v = value;
  // A CommonJS file written by a transpiler: { __esModule: true, default: {...} }.
  if (v !== null && typeof v === 'object' && v.__esModule === true && v.default !== undefined) v = v.default;
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('ironwall: ' + file + ' must export an options object');
  return { options: v, path: file };
}

function failed(file, e) {
  return new Error('ironwall: cannot load ' + file + ': ' + (e && e.message ? e.message : String(e)));
}

/**
 * Load the options file of a project.
 * @param {string} cwd the directory to look in
 * @returns {Promise<{options: object, path: string}|null>} null when the directory has none;
 *   rejects with an error naming the file when it cannot be read or does not export an object
 */
async function loadConfig(cwd) {
  const file = find(cwd);
  if (file === null) return null;
  let value;
  try {
    if (file.endsWith('.json')) value = JSON.parse(fs.readFileSync(file, 'utf8'));
    else {
      const ns = await import(pathToFileURL(file).href);
      value = ns.default;
    }
  } catch (e) { throw failed(file, e); }
  return unwrap(file, value);
}

/**
 * The same without a promise, for callers that cannot wait. An .mjs file (or a .js file of
 * an ES-module project) loads only where the runtime can require ES modules.
 * @returns {{options: object, path: string}|null}
 */
function loadConfigSync(cwd) {
  const file = find(cwd);
  if (file === null) return null;
  let value;
  try {
    if (file.endsWith('.json')) value = JSON.parse(fs.readFileSync(file, 'utf8'));
    else {
      const loaded = require(file);
      value = loaded !== null && typeof loaded === 'object' && loaded.default !== undefined && Object.prototype.toString.call(loaded) === '[object Module]' ? loaded.default : loaded;
    }
  } catch (e) { throw failed(file, e); }
  return unwrap(file, value);
}

/**
 * Build the firewall a project's options describe, silent and without a server.
 * @param {{cwd: string}} io
 * @returns {Promise<{wall: Function, guard: object, reporting: object, file: string|null}>}
 */
async function openWall(io) {
  const found = await loadConfig(io.cwd);
  const options = Object.assign({}, found === null ? null : found.options, { log: false });
  const wall = require('../..')(options);
  return { wall, guard: wall.guard, reporting: require('../modules/report').reporterFor(wall.guard), file: found === null ? null : found.path };
}

/**
 * Read "--name value" and "--flag" arguments.
 * @param {string[]} args
 * @param {object} spec { '--min': 'number', '--baseline': 'string', '--write-baseline': 'boolean' }
 * @returns {{values: object, rest: string[], error: string}}
 */
function flags(args, spec) {
  const values = {};
  const rest = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const kind = Object.prototype.hasOwnProperty.call(spec, a) ? spec[a] : undefined;
    if (kind === undefined) {
      if (a.startsWith('--')) return { values, rest, error: 'unknown option ' + a };
      rest.push(a);
      continue;
    }
    const key = a.slice(2);
    if (kind === 'boolean') { values[key] = true; continue; }
    const v = args[++i];
    if (v === undefined) return { values, rest, error: a + ' needs a value' };
    if (kind === 'number') {
      const n = Number(v);
      if (!Number.isFinite(n) || n < 0) return { values, rest, error: a + ' needs a number, got "' + v + '"' };
      values[key] = n;
    } else values[key] = v;
  }
  return { values, rest, error: '' };
}

/** A route inventory file: ["GET /x", ...], { routes: [...] } or a baseline ({ routes: { "GET /x": {...} } }). */
function readRoutes(cwd, file) {
  const full = path.resolve(cwd, file);
  let data;
  try { data = JSON.parse(fs.readFileSync(full, 'utf8')); } catch (e) { throw failed(full, e); }
  const routes = Array.isArray(data) ? data : (data !== null && typeof data === 'object' ? data.routes : undefined);
  if (Array.isArray(routes)) return { routes };
  if (routes !== null && typeof routes === 'object') return { routes: Object.keys(routes).filter((k) => k !== '*') };
  throw new Error('ironwall: ' + full + ' must hold an array of routes ("GET /path") or { "routes": [...] }');
}

module.exports = { loadConfig, loadConfigSync, openWall, flags, readRoutes, NAMES };
