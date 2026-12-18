'use strict';

/**
 * Starting a program without a shell.
 *
 * Most command injection is not a clever payload: it is a command line built by joining
 * strings and handed to `/bin/sh`. These helpers never use a shell. The program and its
 * arguments stay separate values, so a semicolon, a backtick or a pipe in an argument is
 * text the program receives, not syntax a shell acts on.
 *
 * On top of that they refuse an argument that came from the request and poses as an option
 * ("--upload-pack=...", "-o/tmp/x"): without a shell that is the one way left to change what
 * a program does.
 */

const { IronwallError, activeContext } = require('../guard');
const { inputsOf } = require('../rasp/inputs');
const { findArgumentInjection } = require('../rasp/shell');

const PROGRAM = /^[A-Za-z0-9_.\-\\/:+@]{1,512}$/;

function checkProgram(file) {
  if (typeof file !== 'string' || file.length === 0) throw new TypeError('ironwall: run() needs the name or path of a program');
  if (!PROGRAM.test(file)) throw new TypeError('ironwall: "' + file.slice(0, 40) + '" is not a plain program name or path; run() never uses a shell');
}

function checkArgs(args) {
  if (args === undefined || args === null) return [];
  if (!Array.isArray(args)) throw new TypeError('ironwall: run() takes the arguments as an array, so that nothing in them can become syntax');
  const out = new Array(args.length);
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (typeof a === 'string') { out[i] = a; continue; }
    if (typeof a === 'number' || typeof a === 'boolean' || typeof a === 'bigint') { out[i] = String(a); continue; }
    throw new TypeError('ironwall: argument ' + i + ' of run() must be a string, number or boolean');
  }
  return out;
}

/** Options the caller may not set: they would bring a shell back. */
function childOptions(opts) {
  const o = opts === undefined || opts === null ? {} : opts;
  if (typeof o !== 'object') throw new TypeError('ironwall: run() options must be an object');
  if (o.shell !== undefined && o.shell !== false) throw new TypeError('ironwall: run() never starts a shell; pass the program and its arguments separately');
  const out = {};
  for (const key of Object.keys(o)) {
    if (key === 'shell' || key === 'allowOptions') continue;
    out[key] = o[key];
  }
  // Node coerces this option with !!, so anything truthy disables the quoting, not just `true`.
  if (out.windowsVerbatimArguments) throw new TypeError('ironwall: run() cannot pass arguments verbatim on Windows; the quoting is what keeps them apart');
  out.shell = false;
  return out;
}

/**
 * An argument that came in with the request and starts with "-" changes which switches the
 * program sees. The application can allow it on purpose with `allowOptions: true`.
 */
function checkOptionInjection(file, args, opts) {
  if (opts && opts.allowOptions === true) return;
  const active = activeContext();
  if (active === null || args.length === 0) return;
  let culprit = null;
  try { culprit = findArgumentInjection(args, inputsOf(active.ctx)); } catch (e) { active.guard._internalError(e, 'safe.exec'); return; }
  if (culprit === null) return;
  active.guard._sinkViolation('cmdi.argument', 'request value poses as an option to ' + file.slice(0, 40) + ': ' + culprit.slice(0, 60), 5, active.ctx);
  throw new IronwallError('cmdi.argument', 'Argument not allowed');
}

/**
 * Start a program and wait for it. No shell is involved at any point.
 * @param {string} file program name or path
 * @param {Array<string|number|boolean>} [args]
 * @param {object} [opts] child_process.execFile options, plus allowOptions to permit
 *   request-supplied arguments that start with "-"
 * @returns {Promise<{stdout: string|Buffer, stderr: string|Buffer}>}
 */
function run(file, args, opts) {
  let list;
  let options;
  try {
    checkProgram(file);
    list = checkArgs(args);
    options = childOptions(opts);
    checkOptionInjection(file, list, opts);
  } catch (e) { return Promise.reject(e); }
  const { execFile } = require('child_process');
  return new Promise((resolve, reject) => {
    execFile(file, list, options, (err, stdout, stderr) => {
      if (err) { err.stdout = stdout; err.stderr = stderr; reject(err); return; }
      resolve({ stdout, stderr });
    });
  });
}

/**
 * The same without waiting on the event loop.
 * @returns {{stdout: string|Buffer, stderr: string|Buffer, status: number|null}}
 */
function runSync(file, args, opts) {
  checkProgram(file);
  const list = checkArgs(args);
  const options = childOptions(opts);
  checkOptionInjection(file, list, opts);
  const { spawnSync } = require('child_process');
  const out = spawnSync(file, list, options);
  if (out.error) throw out.error;
  return { stdout: out.stdout, stderr: out.stderr, status: out.status };
}

module.exports = { run, runSync };
