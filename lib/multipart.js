'use strict';

/**
 * Streaming multipart/form-data validator.
 *
 * Multipart is where web application firewalls are most often bypassed: the
 * firewall and the application disagree about where a field starts or what it
 * is called. This parser therefore accepts only the canonical form that
 * browsers and mainstream HTTP libraries produce and refuses everything else,
 * instead of guessing what a lenient parser downstream might make of it.
 *
 * It also enforces the limits whose absence caused a series of denial-of-service
 * bugs in multipart libraries: number of parts, header size, field-name length,
 * bracket nesting and array index size.
 */

const BCHARS = /^[0-9A-Za-z'()+_,\-./:=?]{1,70}$/;
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const CT_TYPE = 'multipart/form-data';
// A Content-Type longer than this cannot be a well-formed multipart header: the type is 19
// characters, a boundary is at most 70, and the only other parameter this accepts is a charset.
const MAX_CONTENT_TYPE = 512;
const CRLF2 = Buffer.from('\r\n\r\n');
const MAX_PART_HEADER = 4096;
const files = require('./privacy/files');

// Findings about the contents of a file part and the status each is answered with. A file
// part is only looked at when the privacy module has bound its settings to this firewall's
// limits (lib/privacy/files.js bind()); without it nothing below runs and nothing is kept.
const CONTENT_STATUS = {
  'upload.file-too-large': [413, 1],
  'upload.filename-masked': [400, 5],
  'upload.filename-unsafe': [400, 0],
  'upload.double-extension': [400, 2],
  'upload.executable-content': [400, 8],
  'upload.disguised-type': [400, 5],
  'upload.type-mismatch': [400, 0],
  'upload.polyglot': [400, 8],
  'upload.script-in-image': [400, 3],
  'upload.svg-script': [400, 5],
  'upload.unscannable': [400, 2],
  'upload.html-script': [400, 0],
  'upload.pdf-launch': [400, 5],
  'upload.pdf-script': [400, 0],
  'upload.archive-path-escape': [400, 8],
  'upload.archive-symlink': [400, 2],
  'upload.archive-bomb': [413, 8],
  'upload.archive-entries': [400, 2],
  'upload.archive-nested': [400, 0]
};

/** Turn a content finding into the violation shape the guard acts on. */
function contentViolation(finding) {
  const known = CONTENT_STATUS[finding.id];
  return { id: finding.id, status: known === undefined ? 400 : known[0], strikes: known === undefined ? 0 : known[1], detail: finding.detail || '' };
}

function fail(id, detail) { return { id, status: 400, strikes: 3, detail: detail || '' }; }

/** The characters JavaScript's \s matches, as a test on one code unit. */
function isSpace(code) {
  return code === 0x20 || (code >= 0x09 && code <= 0x0d) || code === 0xa0 || code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) || code === 0x2028 || code === 0x2029 || code === 0x202f ||
    code === 0x205f || code === 0x3000 || code === 0xfeff;
}

/** A parameter name: the token characters this header is allowed to use. */
function isNameChar(code) {
  return (code >= 0x61 && code <= 0x7a) || (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x30 && code <= 0x39) || code === 0x2a || code === 0x2d; // a-z A-Z 0-9 * -
}

/**
 * Extract the boundary from a Content-Type header.
 *
 * One left-to-right pass, no backtracking: this header is attacker-controlled on every
 * upload, and a grammar of repeated optional-whitespace groups is the classic shape that
 * a regex engine explores exponentially.
 * @returns {{boundary: string}|{error: object}}
 */
function parseBoundary(contentType) {
  const s = String(contentType).trim();
  if (s.length > MAX_CONTENT_TYPE) return { error: fail('multipart.content-type') };
  if (s.length < CT_TYPE.length || s.slice(0, CT_TYPE.length).toLowerCase() !== CT_TYPE) return { error: fail('multipart.content-type') };
  const n = s.length;
  let i = CT_TYPE.length;
  while (i < n && isSpace(s.charCodeAt(i))) i++;
  let boundary;
  const seen = new Set();
  while (i < n) {
    if (s.charCodeAt(i) !== 59) return { error: fail('multipart.content-type') }; // ';'
    i++;
    while (i < n && isSpace(s.charCodeAt(i))) i++;
    const nameAt = i;
    while (i < n && isNameChar(s.charCodeAt(i))) i++;
    if (i === nameAt) return { error: fail('multipart.content-type') };
    const name = s.slice(nameAt, i).toLowerCase();
    while (i < n && isSpace(s.charCodeAt(i))) i++;
    if (i >= n || s.charCodeAt(i) !== 61) return { error: fail('multipart.content-type') }; // '='
    i++;
    while (i < n && isSpace(s.charCodeAt(i))) i++;
    let value;
    if (i < n && s.charCodeAt(i) === 34) { // quoted-string, no escapes
      const from = ++i;
      while (i < n && s.charCodeAt(i) !== 34) i++;
      if (i >= n) return { error: fail('multipart.content-type') };
      value = s.slice(from, i);
      i++;
    } else {
      const from = i;
      while (i < n) {
        const c = s.charCodeAt(i);
        if (c === 59 || c === 34 || isSpace(c)) break;
        i++;
      }
      value = s.slice(from, i);
    }
    while (i < n && isSpace(s.charCodeAt(i))) i++;
    if (seen.has(name)) return { error: fail('multipart.duplicate-parameter', name) };
    seen.add(name);
    if (name === 'boundary') boundary = value;
    else if (name !== 'charset') return { error: fail('multipart.unexpected-parameter', name.slice(0, 40)) };
  }
  if (boundary === undefined || !BCHARS.test(boundary)) return { error: fail('multipart.boundary') };
  return { boundary };
}

/** Parse a Content-Disposition value strictly. @returns {object|null} parameter map, or null when malformed */
function parseDisposition(value) {
  let i = 0;
  const n = value.length;
  const semi = value.indexOf(';');
  const type = (semi === -1 ? value : value.slice(0, semi)).trim().toLowerCase();
  if (type !== 'form-data') return null;
  if (semi === -1) return {};
  i = semi;
  const params = {};
  while (i < n) {
    if (value.charCodeAt(i) !== 59) return null; // ';'
    i++;
    while (i < n && value.charCodeAt(i) === 32) i++;
    if (i >= n) break; // trailing ';' is tolerated
    let j = i;
    while (j < n && value.charCodeAt(j) !== 61) j++;
    if (j >= n) return null;
    const key = value.slice(i, j).trim().toLowerCase();
    if (!/^[a-z]{1,16}\*?$/.test(key) || Object.prototype.hasOwnProperty.call(params, key)) return null;
    i = j + 1;
    let val = '';
    if (value.charCodeAt(i) === 34) { // quoted-string
      i++;
      let closed = false;
      while (i < n) {
        const c = value.charCodeAt(i);
        if (c === 92 && i + 1 < n && (value.charCodeAt(i + 1) === 34 || value.charCodeAt(i + 1) === 92)) { val += value[i + 1]; i += 2; continue; }
        if (c === 34) { closed = true; i++; break; }
        val += value[i]; i++;
      }
      if (!closed) return null;
    } else {
      j = i;
      while (j < n && value.charCodeAt(j) !== 59) j++;
      val = value.slice(i, j).trim();
      if (val.length === 0 || /["\s]/.test(val)) return null;
      i = j;
    }
    while (i < n && value.charCodeAt(i) === 32) i++;
    params[key] = val;
  }
  return params;
}

/** Structural limits on a form field name ("a[b][0]"). @returns {string|null} violation id */
function checkFieldName(name, limits) {
  if (name.length === 0) return 'field.empty-name';
  if (name.length > limits.fieldNameLength) return 'field.name-too-long';
  let depth = 0;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c === 91) { // '['
      if (++depth > limits.fieldNesting) return 'field.nesting-too-deep';
      // numeric index?
      let j = i + 1;
      let num = 0;
      let digits = 0;
      while (j < name.length && name.charCodeAt(j) >= 48 && name.charCodeAt(j) <= 57 && digits < 12) { num = num * 10 + (name.charCodeAt(j) - 48); digits++; j++; }
      if (digits > 0 && name.charCodeAt(j) === 93 && num > limits.arrayIndex) return 'field.array-index-too-large';
      if (digits >= 12) return 'field.array-index-too-large';
    }
  }
  return null;
}

class MultipartInspector {
  /**
   * @param {string} boundary
   * @param {object} limits { multipartParts, files, field, fieldNameLength, fieldNesting, arrayIndex }
   * @param {object} hooks  { name(name), field(name, value), file(name, filename, contentType) } each returns a violation or null,
   *   and the optional `decide(violation)`: it answers with the violation to stop on, or null when
   *   the rule behind it only records (lib/guard.js `_streamFinding`). Parsing then goes on, so a
   *   part that trips a recorded rule cannot hide the parts after it.
   * @param {boolean} strict refuse non-canonical constructs
   */
  constructor(boundary, limits, hooks, strict) {
    this.first = Buffer.from('--' + boundary);
    this.delim = Buffer.from('\r\n--' + boundary);
    this.limits = limits;
    this.hooks = hooks;
    // What a file part may be, and how much of it is kept to find out. null: content
    // inspection is not in use, and file bytes are counted but never held.
    this.content = files.settingsFor(limits);
    this.fileLimit = this.content === null ? 0 : (this.content.fileSize > 0 ? this.content.fileSize : (limits.upload || 0));
    this.buffered = 0; // file parts whose bytes are being kept this request
    this.strict = strict !== false;
    this.decide = typeof hooks.decide === 'function' ? hooks.decide : null;
    this.buf = null;
    this.state = 0; // 0 start, 1 after boundary, 2 headers, 3 body, 4 done
    this.parts = 0;
    this.files = 0;
    this.cur = null; // { name, file: bool, chunks: [], size }
    this.bytes = 0;
  }

  /** @returns {object|null} violation */
  write(chunk) {
    this.bytes += chunk.length;
    this.buf = this.buf === null || this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
    return this._run(false);
  }

  /** Call when the body has ended. @returns {object|null} violation */
  end() {
    const v = this._run(true);
    if (v !== null) return v;
    if (this.state !== 4) return fail('multipart.truncated');
    return null;
  }

  _run(final) {
    for (;;) {
      const buf = this.buf;
      if (buf === null) return null;
      switch (this.state) {
        case 0: {
          const need = this.first.length;
          if (buf.length < need) return final && buf.length > 0 ? fail('multipart.preamble') : null;
          if (buf.compare(this.first, 0, need, 0, need) !== 0) return fail('multipart.preamble');
          this.buf = buf.subarray(need);
          this.state = 1;
          break;
        }
        case 1: {
          if (buf.length < 2) return null;
          if (buf[0] === 45 && buf[1] === 45) { // "--": closing delimiter
            this.buf = buf.subarray(2);
            this.state = 4;
            break;
          }
          if (buf[0] !== 13 || buf[1] !== 10) return fail('multipart.boundary-padding');
          this.buf = buf.subarray(2);
          this.state = 2;
          if (++this.parts > this.limits.multipartParts) return { id: 'multipart.too-many-parts', status: 413, strikes: 3, detail: '' };
          break;
        }
        case 2: {
          const end = buf.indexOf(CRLF2);
          if (end === -1) {
            if (buf.length > MAX_PART_HEADER) return fail('multipart.header-too-large');
            return null;
          }
          if (end > MAX_PART_HEADER) return fail('multipart.header-too-large');
          const v = this._headers(buf.toString('utf8', 0, end));
          if (v !== null) return v;
          this.buf = buf.subarray(end + 4);
          this.state = 3;
          break;
        }
        case 3: {
          const idx = buf.indexOf(this.delim);
          const cur = this.cur;
          if (idx === -1) {
            // keep a tail that could be the start of the delimiter
            const keep = Math.min(buf.length, this.delim.length - 1);
            const body = buf.length - keep;
            if (body > 0) {
              const v = this._judge(this._data(cur, buf.subarray(0, body)));
              this.buf = buf.subarray(body);   // consumed either way: a recorded finding reads on
              if (v !== null) return v;
            }
            return null;
          }
          let v = this._judge(this._data(cur, buf.subarray(0, idx)));
          if (v === null && cur.file && this.content !== null && cur.head !== null) v = this._judge(this._inspect(cur, true));
          if (v === null && !cur.file) v = this._judge(this.hooks.field(cur.name, Buffer.concat(cur.chunks, cur.size).toString('utf8')));
          this.cur = null;
          this.buf = buf.subarray(idx + this.delim.length);
          this.state = 1;
          if (v !== null) return v;
          break;
        }
        default: {
          // after the closing delimiter: only one line break may follow
          if (buf.length === 0) return null;
          this.epilogue = (this.epilogue || 0) + buf.length;
          if (this.strict) {
            if (this.epilogue > 2) return fail('multipart.epilogue');
            for (let i = 0; i < buf.length; i++) if (buf[i] !== 13 && buf[i] !== 10) return fail('multipart.epilogue');
          }
          this.buf = null;
          return null;
        }
      }
    }
  }

  /**
   * A finding the caller may decide not to act on. Only the checks on a part's name, type and
   * contents go through here: a malformed body is a parse-integrity failure, and reading on
   * through one would mean guessing where the next part starts.
   * @returns {object|null} the violation to stop on
   */
  _judge(v) {
    if (v === null || this.decide === null) return v;
    return this.decide(v);
  }

  _data(cur, part) {
    if (part.length === 0) return null;
    cur.size += part.length;
    if (!cur.file) {
      if (cur.size > this.limits.field) return { id: 'multipart.field-too-large', status: 413, strikes: 2, detail: '' };
      cur.chunks.push(part);
      return null;
    }
    if (this.content === null) return null;
    if (this.fileLimit > 0 && cur.size > this.fileLimit) {
      return contentViolation({ id: 'upload.file-too-large', detail: cur.size + ' bytes in one file' });
    }
    return this._keep(cur, part);
  }

  /**
   * Keep the window of a file part that its contents are judged from: the first
   * `headBytes`, and the last `tailBytes` for the formats whose structure lives at the end
   * (a ZIP directory, a ZIP appended to an image). Both are bounded, so a file of any size
   * costs the same.
   */
  _keep(cur, part) {
    const c = this.content;
    if (cur.head !== null && cur.headLen < c.headBytes) {
      const room = c.headBytes - cur.headLen;
      const take = part.length <= room ? part : part.subarray(0, room);
      cur.head.push(take);
      cur.headLen += take.length;
      if (cur.headLen >= c.headBytes && !cur.early) {
        cur.early = true;
        const found = this._inspect(cur, false);
        if (found !== null) return found;
      }
    }
    if (cur.tail !== null) {
      cur.tail.push(part);
      cur.tailLen += part.length;
      if (cur.tailLen > c.tailBytes * 2) {
        const joined = Buffer.concat(cur.tail, cur.tailLen);
        const cut = joined.subarray(joined.length - c.tailBytes);
        cur.tail = [cut];
        cur.tailLen = cut.length;
      }
    }
    return null;
  }

  /**
   * Judge a file part from the bytes kept for it.
   * @param {boolean} complete whether the whole part has been seen
   * @returns {object|null} violation
   */
  _inspect(cur, complete) {
    if (this.content === null || cur.head === null) return null;
    const head = cur.head.length === 1 ? cur.head[0] : Buffer.concat(cur.head, cur.headLen);
    let tail = null;
    if (complete && cur.tail !== null) {
      tail = cur.tail.length === 1 ? cur.tail[0] : Buffer.concat(cur.tail, cur.tailLen);
      if (tail.length > this.content.tailBytes) tail = tail.subarray(tail.length - this.content.tailBytes);
    }
    let finding = null;
    try {
      finding = files.inspectFile({ filename: cur.filename, contentType: cur.ctype, head, tail, size: complete ? cur.size : -1 }, this.content);
    } catch (_) {
      // A file the inspector cannot read is not a reason to refuse an upload.
      finding = null;
    }
    if (finding === null) return null;
    // An archive's entry list is only complete once the whole file has been seen.
    if (!complete && finding.id.startsWith('upload.archive')) return null;
    return contentViolation(finding);
  }

  _headers(text) {
    let disposition = null;
    let ctype = '';
    const lines = text.split('\r\n');
    if (lines.length > 8) return fail('multipart.too-many-part-headers');
    for (const line of lines) {
      if (line.length === 0) return fail('multipart.blank-header-line');
      if (line.indexOf('\n') !== -1 || line.indexOf('\0') !== -1 || line.indexOf('\r') !== -1) return fail('multipart.bare-line-break');
      const c = line.indexOf(':');
      if (c < 1) return fail('multipart.malformed-header');
      const name = line.slice(0, c);
      if (!TOKEN.test(name)) return fail('multipart.malformed-header');
      const value = line.slice(c + 1).trim();
      const lname = name.toLowerCase();
      if (lname === 'content-disposition') {
        if (disposition !== null) return fail('multipart.duplicate-disposition');
        disposition = value;
      } else if (lname === 'content-type') {
        if (ctype !== '') return fail('multipart.duplicate-part-type');
        ctype = value;
        if (ctype.length > 255) return fail('multipart.part-type');
        const cs = /;\s*charset\s*=\s*"?([^";\s]{1,40})"?/i.exec(ctype);
        if (cs !== null && !/^(?:utf-?8|us-ascii|ascii)$/i.test(cs[1])) return fail('multipart.part-charset', cs[1].slice(0, 40));
        if (/^multipart\//i.test(ctype)) return fail('multipart.nested');
      } else if (lname === 'content-transfer-encoding') {
        if (this.strict && !/^(?:binary|8bit|7bit)$/i.test(value)) return fail('multipart.transfer-encoding', value.slice(0, 40));
      } else if (lname === 'content-length') {
        if (!/^\d{1,15}$/.test(value)) return fail('multipart.malformed-header');
      } else if (this.strict) {
        return fail('multipart.unexpected-part-header', lname.slice(0, 40));
      }
    }
    if (disposition === null) return fail('multipart.missing-disposition');
    const params = parseDisposition(disposition);
    if (params === null) return fail('multipart.malformed-disposition');
    for (const k of Object.keys(params)) {
      if (k !== 'name' && k !== 'filename' && k !== 'filename*') { if (this.strict) return fail('multipart.unexpected-disposition-parameter', k); }
    }
    if (params.name === undefined) return fail('multipart.missing-name');
    const name = params.name;
    const nameIssue = checkFieldName(name, this.limits);
    if (nameIssue !== null) return fail(nameIssue);
    let v = this._judge(this.hooks.name(name));
    if (v !== null) return v;
    let filename = params.filename;
    if (params['filename*'] !== undefined) {
      if (filename !== undefined) return fail('multipart.ambiguous-filename');
      const ext = /^(?:utf-8|iso-8859-1)'[\w-]{0,16}'(.*)$/i.exec(params['filename*']);
      if (ext === null) return fail('multipart.malformed-filename');
      try { filename = decodeURIComponent(ext[1]); } catch (_) { return fail('multipart.malformed-filename'); }
    }
    const cur = { name, file: filename !== undefined, chunks: [], size: 0, head: null, tail: null, headLen: 0, tailLen: 0, early: false, filename: '', ctype: '' };
    if (cur.file) {
      if (++this.files > this.limits.files) return { id: 'multipart.too-many-files', status: 413, strikes: 2, detail: '' };
      v = this._judge(this.hooks.file(name, filename, ctype));
      if (v !== null) return v;
      if (this.content !== null) {
        cur.filename = filename;
        cur.ctype = ctype;
        const named = files.checkName(filename, this.content);
        if (named !== null) {
          const decided = this._judge(contentViolation(named));
          if (decided !== null) return decided;
        }
        if (this.buffered < this.content.maxBufferedFiles) {
          this.buffered++;
          cur.head = [];
          cur.headLen = 0;
          cur.tail = [];
          cur.tailLen = 0;
          cur.early = false;
        } else {
          cur.head = null;
          cur.tail = null;
        }
      }
    }
    this.cur = cur;
    return null;
  }
}

module.exports = { MultipartInspector, parseBoundary, parseDisposition, checkFieldName };
