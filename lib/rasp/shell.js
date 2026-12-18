'use strict';

/**
 * Command-execution guard.
 *
 * Wraps child_process so that a value from the current request cannot change
 * what a shell command does. A request value that appears in a command line is
 * acceptable only where the shell treats it as plain text: inside single quotes,
 * or - if it carries no shell syntax - anywhere. Everything else is stopped
 * before the process is started.
 */

const { inputsOf, findIn } = require('./inputs');
const { IronwallError, activeContext } = require('../guard');

const META_UNQUOTED = /[;&|`$<>(){}\n\r'"\\]/;
const META_DOUBLE = /["$`\\]/;
// cmd.exe: single quotes do not quote anything, "^" escapes outside quotes and "%VAR%" is expanded inside them.
const WIN_META = /[&|<>^()"%\n\r]/;
const WIN_DOUBLE = /["%]/;
// PowerShell adds its own statement separator, escape character and subexpressions, and does quote with "'".
const PS_META = /[&|<>^()"%;`$@{}\n\r']/;
const PS_DOUBLE = /["$`]/;
const OPTION = /^--?[a-z]/;

const POSIX = 0;
const CMD = 1;
const POWERSHELL = 2;
const WIN_SHELLS = new Set(['cmd', 'cmd.exe']);
const PS_SHELLS = new Set(['powershell', 'powershell.exe', 'pwsh', 'pwsh.exe']);
// Naming one of these as the program is the other half of the `shell: true` idiom: the command
// line the shell parses arrives in the argument list instead of in the first argument.
const POSIX_SHELLS = new Set(['sh', 'bash', 'zsh', 'ksh', 'dash', 'ash', 'csh', 'tcsh', 'fish', 'busybox']);

/** The program name a command line starts with, without directory or quotes, lower-cased. */
function exeOf(command) {
  const n = command.length;
  let i = 0;
  while (i < n && command.charCodeAt(i) <= 32) i++;
  const quote = command.charCodeAt(i) === 34 ? 34 : 0;
  if (quote !== 0) i++;
  const start = i;
  while (i < n) { const c = command.charCodeAt(i); if (quote !== 0 ? c === quote : c <= 32) break; i++; }
  let tok = command.slice(start, i);
  const slash = Math.max(tok.lastIndexOf('/'), tok.lastIndexOf('\\'));
  if (slash !== -1) tok = tok.slice(slash + 1);
  return tok.toLowerCase();
}

/** Which quoting rules apply: the host's, unless the command runs through a Windows shell by name. */
function shellKind(exe) {
  if (PS_SHELLS.has(exe)) return POWERSHELL;
  if (WIN_SHELLS.has(exe)) return CMD;
  return process.platform === 'win32' ? CMD : POSIX;
}

/** Quoting state of a POSIX shell command line at `pos`: 0 unquoted, 1 single-quoted, 2 double-quoted. */
function quoteStateAt(cmd, pos) {
  let state = 0;
  for (let i = 0; i < pos; i++) {
    const c = cmd.charCodeAt(i);
    if (state === 1) { if (c === 39) state = 0; continue; }
    if (c === 92) { i++; continue; }
    if (state === 2) { if (c === 34) state = 0; continue; }
    if (c === 39) state = 1; else if (c === 34) state = 2;
  }
  return state;
}

/**
 * Quoting state of a Windows command line at `pos`.
 * A backslash is an ordinary path character here; "^" (and "`" under PowerShell) escapes the next
 * character outside quotes, and only PowerShell knows single-quoted strings.
 */
function winQuoteStateAt(cmd, pos, ps) {
  let state = 0;
  for (let i = 0; i < pos; i++) {
    const c = cmd.charCodeAt(i);
    if (state === 1) { if (c === 39) state = 0; continue; }
    if (state === 2) { if (c === 34) state = 0; continue; }
    if (c === 94 || (ps && c === 96)) { i++; continue; }
    if (c === 34) state = 2; else if (ps && c === 39) state = 1;
  }
  return state;
}

/**
 * @param {string} command the command line as the shell will receive it
 * @param {object} idx request values, from inputsOf()
 * @param {number} [kind] 0 POSIX, 1 cmd.exe, 2 PowerShell; taken from the command itself when left out
 * @returns {string|null} the request value that alters the command, or null
 */
function findCommandInjection(command, idx, kind) {
  if (idx.list.length === 0) return null;
  const lower = command.toLowerCase();
  const k = kind === undefined ? shellKind(exeOf(lower)) : kind;
  let culprit = null;
  findIn(idx, lower, 2, (value, pos) => {
    let state;
    let bad;
    if (k === POSIX) {
      state = quoteStateAt(lower, pos);
      if (state === 1) bad = value.indexOf("'") !== -1;
      else if (state === 2) bad = META_DOUBLE.test(value);
      else bad = META_UNQUOTED.test(value);
    } else {
      const ps = k === POWERSHELL;
      state = winQuoteStateAt(lower, pos, ps);
      if (state === 1) bad = value.indexOf("'") !== -1;
      else if (state === 2) bad = (ps ? PS_DOUBLE : WIN_DOUBLE).test(value);
      else bad = (ps ? PS_META : WIN_META).test(value);
    }
    // A value that starts with a dash and stands as its own word is read by the program as an option.
    if (!bad && state === 0 && OPTION.test(value) && (pos === 0 || lower.charCodeAt(pos - 1) <= 32)) {
      const before = lower.slice(0, pos);
      if (!/(?:^|\s)--\s/.test(before)) bad = true;
    }
    if (bad) { culprit = value; return true; }
    return false;
  });
  return culprit;
}

/** Arguments passed without a shell cannot inject commands, but a request value may still pose as an option. */
function findArgumentInjection(args, idx) {
  if (!Array.isArray(args) || idx.list.length === 0) return null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (typeof a !== 'string') continue;
    if (a === '--') return null; // everything after "--" is an operand
    const v = a.trim().toLowerCase();
    if (v.length >= 2 && OPTION.test(v) && idx.seen.has(v)) return v;
  }
  return null;
}

/** Options of the last protectShell() call: child_process is process-wide, so they are too. */
let OPTS = { monitor: false, allow: null };

const CONTROL = /[\u0000-\u001f\u007f]/g;

/** Report the finding; in monitor mode the request is answered as the application wrote it. */
function report(guard, ctx, id, detail) {
  if (!OPTS.monitor) return guard._sinkViolation(id, detail, 5, ctx) ? new IronwallError(id) : null;
  guard._report(ctx, { id, status: 0, strikes: 0, detail: detail.replace(CONTROL, ' ').slice(0, 160) }, false);
  return null;
}

function basenameOf(name) {
  let tok = String(name).trim();
  const slash = Math.max(tok.lastIndexOf('/'), tok.lastIndexOf('\\'));
  if (slash !== -1) tok = tok.slice(slash + 1);
  return tok.toLowerCase();
}

/**
 * Which shell a program name is, by base name, or -1 when it is not a shell. Unlike shellKind(),
 * which answers for any command, this only recognises interpreters that take a command line.
 */
function shellFamily(base) {
  if (PS_SHELLS.has(base)) return POWERSHELL;
  if (WIN_SHELLS.has(base)) return CMD;
  // bash.exe, dash.exe: the same shells under Windows, where the extension is usually written out.
  const name = base.endsWith('.exe') ? base.slice(0, -4) : base;
  return POSIX_SHELLS.has(name) ? POSIX : -1;
}

/** Does this argument still belong to the shell itself, rather than being the script to run? */
function isShellSwitch(tok, kind) {
  if (tok.length < 2) return false;
  return tok.charCodeAt(0) === 45 || (kind === CMD && tok.charCodeAt(0) === 47);
}

/** Is this the flag whose argument is a command line? */
function isCommandFlag(tok, kind) {
  // POSIX option letters are case-sensitive, and -c may ride in a cluster: `sh -ec '...'`.
  if (kind === POSIX) return tok.charCodeAt(1) !== 45 && tok.indexOf('c', 1) !== -1;
  const lower = tok.toLowerCase();
  if (kind === CMD) return lower === '/c' || lower === '/k';
  // PowerShell accepts any unambiguous prefix of a parameter name; -c is the documented one.
  const name = lower.slice(1);
  return 'command'.startsWith(name) || (name.length >= 3 && 'encodedcommand'.startsWith(name));
}

/**
 * The command line a shell named as the program will run, e.g. spawn('/bin/sh', ['-c', line]).
 * @param {string} file the program being started
 * @param {string[]|null} args
 * @returns {{line: string, kind: number}|null} null when the program is not a shell, or is one
 *   invoked without a command flag (`sh script.sh`), where argument analysis still applies
 */
function shellCommandOf(file, args) {
  const base = basenameOf(file);
  const kind = shellFamily(base);
  if (kind === -1 || !Array.isArray(args)) return null;
  // busybox runs its applets by name, so the shell it is asked for is the first argument.
  let i = base === 'busybox' && args.length > 0 && POSIX_SHELLS.has(basenameOf(args[0])) ? 1 : 0;
  for (; i < args.length; i++) {
    const a = args[i];
    if (typeof a !== 'string') return null;
    const tok = a.trim();
    // The first operand ends the shell's own options; what follows belongs to the script.
    if (!isShellSwitch(tok, kind)) return null;
    if (!isCommandFlag(tok, kind)) continue;
    const line = args[i + 1];
    return typeof line === 'string' ? { line, kind } : null;
  }
  return null;
}

/**
 * @param {string} command the executable, or the whole command line when a shell runs it
 * @param {string[]|null} args
 * @param {number|false} usesShell the shell kind to apply, or false when no shell is involved
 */
function inspect(command, args, usesShell) {
  const active = activeContext();
  if (active === null) return null;
  const guard = active.guard;
  let culprit = null;
  let id = 'cmdi.command';
  try {
    const exe = usesShell === false ? basenameOf(command) : exeOf(String(command).toLowerCase());
    if (OPTS.allow !== null && OPTS.allow.has(exe)) return null;
    const idx = inputsOf(active.ctx);
    if (usesShell !== false) {
      const line = Array.isArray(args) && args.length ? command + ' ' + args.join(' ') : command;
      culprit = findCommandInjection(String(line), idx, usesShell);
    } else {
      culprit = findArgumentInjection(args, idx);
      id = 'cmdi.argument';
    }
  } catch (e) { guard._internalError(e, 'shell'); return null; }
  if (culprit === null) return null;
  return report(guard, active.ctx, id, 'request value changes the command: ' + culprit.slice(0, 100));
}

const PATCHED = Symbol.for('ironwall.shell');

/**
 * Guard child_process. The firewall calls it when it is created (`runtime`), which is why it has
 * to be created before other modules take their own references to exec/spawn; call it again only
 * to pass options.
 * @param {object} guard
 * @param {object} [opts] { mode: 'block' | 'monitor', allow: string[] } program names that are never checked
 */
function protectShell(guard, opts) {
  guard._enableRasp();
  // The last call decides, so that a second protectShell() can widen or narrow what is checked.
  const o = opts !== null && opts !== undefined && typeof opts === 'object' ? opts : {};
  const allow = Array.isArray(o.allow) && o.allow.length > 0 ? new Set(o.allow.map(basenameOf)) : null;
  OPTS = { monitor: o.mode === 'monitor', allow };
  const cp = require('child_process');
  if (cp[PATCHED]) return cp;
  Object.defineProperty(cp, PATCHED, { value: true, enumerable: false, configurable: true });
  const util = require('util');

  const wrap = (name, analyse) => {
    const orig = cp[name];
    if (typeof orig !== 'function') return;
    const wrapped = function () {
      const err = analyse(arguments);
      if (err !== null) throw err;
      return orig.apply(this, arguments);
    };
    Object.defineProperty(wrapped, 'name', { value: name });
    const custom = orig[util.promisify.custom];
    if (typeof custom === 'function') {
      Object.defineProperty(wrapped, util.promisify.custom, {
        value: function () {
          const err = analyse(arguments);
          if (err !== null) return Promise.reject(err);
          return custom.apply(this, arguments);
        }
      });
    }
    cp[name] = wrapped;
  };

  const optsOf = (args, from) => {
    for (let i = from; i < args.length; i++) {
      const a = args[i];
      if (a !== null && typeof a === 'object' && !Array.isArray(a)) return a;
    }
    return null;
  };
  // `shell: '/bin/sh'` or `shell: 'powershell.exe'` names the interpreter whose rules apply.
  const kindOf = (shell, command) => (typeof shell === 'string' && shell.length > 0 ? shellKind(basenameOf(shell)) : shellKind(exeOf(command.toLowerCase())));
  const shellString = (args) => { const command = String(args[0]); const o = optsOf(args, 1); return inspect(command, null, kindOf(o && o.shell, command)); };
  const fileAndArgs = (args) => {
    const list = Array.isArray(args[1]) ? args[1] : null;
    const o = optsOf(args, 1);
    const command = String(args[0]);
    if (o && o.shell) return inspect(command, list, kindOf(o.shell, command));
    // A shell named as the executable runs the command line that follows its command flag exactly
    // as `shell: true` would, so it gets the same analysis, in that shell's own dialect.
    const direct = shellCommandOf(command, list);
    if (direct !== null) return inspect(direct.line, null, direct.kind);
    return inspect(command, list, false);
  };

  wrap('exec', shellString);
  wrap('execSync', shellString);
  wrap('execFile', fileAndArgs);
  wrap('execFileSync', fileAndArgs);
  wrap('spawn', fileAndArgs);
  wrap('spawnSync', fileAndArgs);
  // fork() is spawn() with the module path as the program: a request value reaching it starts
  // whichever file it names.
  wrap('fork', fileAndArgs);
  try { require('module').syncBuiltinESMExports(); } catch (_) { /* older runtime */ }
  return cp;
}

module.exports = { protectShell, findCommandInjection, findArgumentInjection, quoteStateAt, winQuoteStateAt, shellKind, exeOf, shellCommandOf };
