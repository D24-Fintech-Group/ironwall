'use strict';

/**
 * Escaping helpers for the places the firewall cannot see into.
 *
 * A request filter judges what comes in; these helpers make a value safe where the
 * application puts it: a shell argument, a file-name segment, a SQL identifier, an HTML
 * attribute, an LDAP filter, an XPath expression, a CSV cell, a search query. They are
 * pure functions: no state, no I/O, no request context, nothing to configure.
 *
 * Where a value can never be made safe (an identifier that is not an identifier, a
 * character cmd.exe has no escape for) the helper throws instead of returning something
 * that looks escaped but is not.
 */

const CONTROL = /[\u0000-\u001f\u007f]/;
const CONTROL_ALL = /[\u0000-\u001f\u007f]/g;
// What cmd.exe reads as syntax outside a quoted run. "%" and "!" are not here: they are
// expanded before "^" is applied, which is why shellArg() refuses them outright.
const CMD_META = /[()<>&|^"]/g;
const SQL_IDENT = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
const WIN_DEVICE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

function asText(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  throw new TypeError('ironwall: a value to escape must be a string, number or boolean');
}

/**
 * One argument for a command line that a shell will read.
 * The argument is quoted whole, so nothing in it can become syntax.
 *
 * On Windows two parsers read the same line, one after the other. cmd.exe goes first and
 * knows no backslash escape - it only counts quotes - so the `\"` that the program's own
 * CommandLineToArgvW parser needs would close cmd's quoting and let the rest of the value
 * start a new command. The argument is therefore quoted for CommandLineToArgvW and then
 * every character cmd.exe treats as syntax, the quotes included, is hidden behind "^".
 * cmd strips the carets and hands the program exactly the quoted form.
 * @param {string} value
 * @param {'posix'|'win32'} [platform] defaults to the host's
 * @returns {string} the quoted argument, ready to be concatenated into a command line
 */
function shellArg(value, platform) {
  const text = asText(value);
  const win = platform === undefined || platform === null ? process.platform === 'win32' : platform === 'win32';
  if (text.indexOf('\u0000') !== -1) throw new TypeError('ironwall: a shell argument cannot contain a null byte');
  if (!win) {
    // Inside single quotes a POSIX shell expands nothing; the only character to deal with is the quote itself.
    return "'" + text.split("'").join("'\\''") + "'";
  }
  // cmd.exe expands %VAR% and !VAR! inside quotes and has no escape for them that works everywhere.
  if (text.indexOf('%') !== -1 || text.indexOf('!') !== -1) throw new TypeError('ironwall: "%" and "!" cannot be escaped for cmd.exe; start the program without a shell instead');
  if (CONTROL.test(text)) throw new TypeError('ironwall: a Windows shell argument cannot contain control characters');
  let out = '"';
  let slashes = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '\\') { slashes++; out += c; continue; }
    if (c === '"') { out += '\\'.repeat(slashes) + '\\"'; slashes = 0; continue; }
    slashes = 0;
    out += c;
  }
  return (out + '\\'.repeat(slashes) + '"').replace(CMD_META, '^$&');
}

/**
 * One segment of a file path: a name that can only ever be a name.
 * Separators, control characters, device names and the "." and ".." entries are replaced,
 * so the result can never leave the directory it is joined to.
 * @param {string} value
 * @param {{replacement?: string, maxLength?: number}} [opts]
 * @returns {string} a usable single path segment, never empty
 */
function pathSegment(value, opts) {
  const o = opts || {};
  const replacement = typeof o.replacement === 'string' ? o.replacement : '_';
  const max = typeof o.maxLength === 'number' && o.maxLength > 0 ? Math.min(o.maxLength, 255) : 255;
  let text = asText(value).normalize('NFC');
  let out = '';
  for (let i = 0; i < text.length && out.length < max; i++) {
    const c = text.charCodeAt(i);
    const ch = text[i];
    // Separators, the Windows reserved set, control characters and the sub-directory markers.
    if (c < 32 || c === 127 || ch === '/' || ch === '\\' || ch === ':' || ch === '*' || ch === '?' || ch === '"' || ch === '<' || ch === '>' || ch === '|') out += replacement;
    else out += ch;
  }
  out = out.slice(0, max);
  // Trailing dots and spaces are dropped by Windows, which would turn "a.txt." into "a.txt".
  let end = out.length;
  while (end > 0 && (out[end - 1] === '.' || out[end - 1] === ' ')) end--;
  out = out.slice(0, end);
  if (out === '' || out === '.' || out === '..') return replacement;
  if (WIN_DEVICE.test(out)) return replacement + out;
  return out;
}

// No prototype: the dialect is caller-supplied, and "constructor" must reach the unknown-dialect
// guard below rather than resolve to a function on Object.prototype.
const QUOTES = Object.assign(Object.create(null), {
  standard: ['"', '"'], postgres: ['"', '"'], postgresql: ['"', '"'], pg: ['"', '"'], sqlite: ['"', '"'], sqlite3: ['"', '"'],
  oracle: ['"', '"'], mysql: ['`', '`'], mysql2: ['`', '`'], mariadb: ['`', '`'], mssql: ['[', ']'], tedious: ['[', ']']
});

/**
 * A table, column or sort-field name. Identifiers cannot be bound as parameters, so the only
 * safe source is a list the application fixed: pass it as `allow` whenever the name came from
 * a request.
 * @param {string} name
 * @param {{dialect?: string, allow?: string[]|Set<string>}} [opts]
 * @returns {string} the quoted identifier
 */
function sqlIdentifier(name, opts) {
  const o = opts || {};
  const text = asText(name);
  const allow = o.allow;
  if (allow !== undefined && allow !== null) {
    const ok = allow instanceof Set ? allow.has(text) : (Array.isArray(allow) && allow.indexOf(text) !== -1);
    if (!ok) throw new TypeError('ironwall: "' + text.slice(0, 40).replace(CONTROL_ALL, '') + '" is not one of the identifiers this query allows');
  }
  if (!SQL_IDENT.test(text)) throw new TypeError('ironwall: a SQL identifier must be a letter or "_" followed by letters, digits, "_" or "$" (max 63 characters)');
  const dialect = typeof o.dialect === 'string' ? o.dialect.toLowerCase() : 'standard';
  const q = QUOTES[dialect];
  if (q === undefined) throw new TypeError('ironwall: unknown SQL dialect "' + o.dialect + '"');
  // The identifier cannot contain the closing quote (the pattern above forbids it), but doubling
  // keeps the helper correct if the pattern is ever widened.
  return q[0] + text.split(q[1]).join(q[1] + q[1]) + q[1];
}

const ATTR = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;', '=': '&#61;', '/': '&#47;' };

/**
 * A value that goes inside an HTML attribute. Everything that could end the attribute, end the
 * tag or start an event handler is encoded, so the value is safe quoted or unquoted.
 * @param {string} value
 * @returns {string}
 */
function htmlAttr(value) {
  const text = asText(value);
  let out = '';
  let last = 0;
  for (let i = 0; i < text.length; i++) {
    const e = ATTR[text[i]];
    if (e === undefined) continue;
    out += text.slice(last, i) + e;
    last = i + 1;
  }
  return last === 0 ? text : out + text.slice(last);
}

function hex2(c) { return (c < 16 ? '\\0' : '\\') + c.toString(16); }

/**
 * A value inside an LDAP search filter (RFC 4515).
 * @param {string} value
 * @returns {string}
 */
function ldapFilter(value) {
  const text = asText(value);
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    const ch = text[i];
    if (ch === '\\' || ch === '*' || ch === '(' || ch === ')' || c === 0 || c < 32 || c === 127) out += hex2(c);
    else out += ch;
  }
  return out;
}

/**
 * A value inside an LDAP distinguished name (RFC 4514).
 * @param {string} value
 * @returns {string}
 */
function ldapDn(value) {
  const text = asText(value);
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    const ch = text[i];
    const edge = i === 0 || i === text.length - 1;
    if (ch === ',' || ch === '+' || ch === '"' || ch === '\\' || ch === '<' || ch === '>' || ch === ';' || ch === '=') out += '\\' + ch;
    else if (c < 32 || c === 127) out += hex2(c);
    else if (edge && ch === ' ') out += '\\ ';
    else if (i === 0 && ch === '#') out += '\\#';
    else out += ch;
  }
  return out;
}

/**
 * A value used as a string in an XPath expression. The result is a complete XPath string
 * literal, including its quotes: `//user[@name=` + escapeXPath(name) + `]`.
 * @param {string} value
 * @returns {string}
 */
function xpath(value) {
  const text = asText(value);
  if (text.indexOf("'") === -1) return "'" + text + "'";
  if (text.indexOf('"') === -1) return '"' + text + '"';
  // XPath 1.0 has no escape inside a literal, so the value is built from pieces that have one quote each.
  const parts = text.split("'");
  let out = 'concat(';
  for (let i = 0; i < parts.length; i++) {
    if (i !== 0) out += ', "\'", ';
    out += "'" + parts[i] + "'";
  }
  return out + ')';
}

/**
 * One cell of a CSV or spreadsheet export. A leading "=", "+", "-", "@", tab or carriage return
 * makes Excel and Google Sheets read the cell as a formula; the cell is prefixed with "'" and
 * quoted when it needs to be.
 * @param {string} value
 * @param {{quote?: boolean}} [opts] quote: always wrap in double quotes (default: only when needed)
 * @returns {string}
 */
function csvCell(value, opts) {
  let text = asText(value);
  const first = text.charCodeAt(0);
  // = + - @ TAB CR
  if (first === 61 || first === 43 || first === 45 || first === 64 || first === 9 || first === 13) text = "'" + text;
  const needsQuote = (opts && opts.quote === true) || text.indexOf(',') !== -1 || text.indexOf('"') !== -1 || text.indexOf('\n') !== -1 || text.indexOf('\r') !== -1 || text.indexOf(';') !== -1;
  if (!needsQuote) return text;
  return '"' + text.split('"').join('""') + '"';
}

const LUCENE = new Set(['+', '-', '&', '|', '!', '(', ')', '{', '}', '[', ']', '^', '"', '~', '*', '?', ':', '\\', '/']);

/**
 * A value inside a Lucene or Elasticsearch `query_string`. Every operator character is escaped,
 * so the value can only ever be a term.
 * @param {string} value
 * @returns {string}
 */
function luceneQuery(value) {
  const text = asText(value);
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const c = text.charCodeAt(i);
    if (c < 32 || c === 127) { out += ' '; continue; }
    if (LUCENE.has(ch)) out += '\\';
    out += ch;
  }
  // AND, OR and NOT are operators even unescaped.
  return out.replace(/\b(AND|OR|NOT|TO)\b/g, (m) => m.toLowerCase());
}

module.exports = { shellArg, pathSegment, sqlIdentifier, htmlAttr, ldapFilter, ldapDn, xpath, csvCell, luceneQuery };
