'use strict';

/**
 * What the process can tell about how it is deployed, and what the firewall costs it.
 *
 * Counters, limits and bans live in this process's memory. That is right for one process
 * and wrong in two ways the operator has to hear about at startup: several instances each
 * count for themselves (a limit of 300 is 300 per instance), and a function platform throws
 * the memory away between invocations (nothing is counted at all, while everything that is
 * decided from one request alone still works).
 */

const fs = require('node:fs');
const path = require('node:path');

// Targets of the footprint budget: megabytes of heap, milliseconds to start, bytes of source.
const TARGETS = { heapMB: 30, startupMs: 50, sourceKB: 250 };

const POD_NAME = /^[a-z0-9][a-z0-9.-]{0,200}-(?:[a-z0-9]{5}|\d{1,5})$/;

function count(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

/**
 * Signs that this process is one of several serving the same application.
 * @param {object} env environment variables
 * @param {{isWorker?: boolean}} [cluster] node:cluster
 * @returns {{several: boolean, hints: string[]}}
 */
function detectInstances(env, cluster) {
  const hints = [];
  if (cluster && cluster.isWorker === true) hints.push('node:cluster worker');
  if (env.NODE_APP_INSTANCE !== undefined && env.NODE_APP_INSTANCE !== '') hints.push('NODE_APP_INSTANCE=' + String(env.NODE_APP_INSTANCE).slice(0, 8));
  if (env.pm_id !== undefined && env.pm_id !== '') hints.push('PM2 (pm_id=' + String(env.pm_id).slice(0, 8) + ')');
  if (count(env.WEB_CONCURRENCY) > 1) hints.push('WEB_CONCURRENCY=' + count(env.WEB_CONCURRENCY));
  for (const name of ['REPLICAS', 'REPLICA_COUNT', 'INSTANCE_COUNT']) if (count(env[name]) > 1) hints.push(name + '=' + count(env[name]));
  if (env.KUBERNETES_SERVICE_HOST !== undefined && env.KUBERNETES_SERVICE_HOST !== '') {
    const host = String(env.HOSTNAME || '');
    hints.push(POD_NAME.test(host) ? 'Kubernetes pod of a replicated workload' : 'Kubernetes');
  }
  if (typeof env.DYNO === 'string' && /^[a-z]{1,20}\.\d{1,4}$/.test(env.DYNO) && !env.DYNO.endsWith('.1')) hints.push('Heroku dyno ' + env.DYNO);
  if (count(env.CF_INSTANCE_INDEX) > 0) hints.push('Cloud Foundry instance ' + count(env.CF_INSTANCE_INDEX));
  return { several: hints.length !== 0, hints };
}

const SERVERLESS = [
  ['AWS_LAMBDA_FUNCTION_NAME', 'AWS Lambda'],
  ['VERCEL', 'Vercel'],
  ['K_SERVICE', 'Cloud Run or Cloud Functions'],
  ['FUNCTIONS_WORKER_RUNTIME', 'Azure Functions'],
  ['NETLIFY', 'Netlify']
];

/**
 * Whether the process runs on a function platform.
 * @returns {{detected: boolean, platform: string}}
 */
function detectServerless(env) {
  for (const [name, platform] of SERVERLESS) {
    if (env[name] !== undefined && env[name] !== '' && env[name] !== 'false' && env[name] !== '0') return { detected: true, platform };
  }
  return { detected: false, platform: '' };
}

/** Bytes of JavaScript under a directory, at most `budget` files deep into it. */
function sourceBytes(dir, state) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return 0; }
  let total = 0;
  for (const e of entries) {
    if (state.files >= 5000) break;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== 'node_modules') total += sourceBytes(full, state); continue; }
    if (!e.isFile() || !e.name.endsWith('.js')) continue;
    state.files++;
    try { total += fs.statSync(full).size; } catch (_) { /* gone */ }
  }
  return total;
}

/**
 * Size of the package's own source: everything the entry file can load. Reads the disk,
 * so it is for the command line and never runs at startup.
 * @returns {{sourceKB: number, files: number}}
 */
function sourceSize() {
  const root = path.join(__dirname, '..', '..');
  const state = { files: 1 };
  let bytes = 0;
  try { bytes += fs.statSync(path.join(root, 'index.js')).size; } catch (_) { state.files = 0; }
  bytes += sourceBytes(path.join(root, 'lib'), state);
  return { sourceKB: Math.round(bytes / 1024), files: state.files };
}

module.exports = { detectInstances, detectServerless, sourceSize, TARGETS };
