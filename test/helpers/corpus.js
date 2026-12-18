'use strict';

const fs = require('fs');
const path = require('path');
const { LOC } = require('../../lib/loc');

const LOCS = { name: LOC.NAME, path: LOC.PATH, header: LOC.HEADER, cookie: LOC.COOKIE, file: LOC.FILE, query: LOC.QUERY, body: LOC.BODY, ws: LOC.WS };
const TOKENS = { '{TAB}': '\t', '{CR}': '\r', '{LF}': '\n', '{NUL}': '\0' };

/**
 * Load a corpus file. Lines starting with "# " are comments, "## name" starts a section.
 * @returns {Array<{value: string, locs: number[], section: string, line: number}>}
 */
function load(file) {
  const out = [];
  let section = '';
  const lines = fs.readFileSync(path.join(__dirname, '..', 'corpus', file), 'utf8').split('\n');
  lines.forEach((raw, idx) => {
    if (raw.startsWith('## ')) { section = raw.slice(3).trim(); return; }
    if (raw.startsWith('# ') || raw === '#' || raw === '') return;
    let value = raw;
    let locs = [LOC.QUERY, LOC.BODY];
    const m = /^@(name|path|header|cookie|file|query|body|ws) /.exec(raw);
    if (m) { locs = [LOCS[m[1]]]; value = raw.slice(m[0].length); }
    value = value.replace(/\{(?:TAB|CR|LF|NUL)\}/g, (t) => TOKENS[t]);
    out.push({ value, locs, section, line: idx + 1 });
  });
  return out;
}

module.exports = { load };
