'use strict';

/**
 * What an uploaded file really is (FILE-01, FILE-02, FILE-06, FILE-07, FILE-11, FILE-12).
 *
 * An upload is judged by its bytes, not by its name and not by the type the client
 * declared. The first bytes of every file part are matched against a table of file
 * signatures; the declared type and the extension are then compared with what was found.
 * A file whose bytes say "program" while its name says "holiday.jpg" is a confirmed
 * attack; a file whose bytes say PNG while its name says .jpg is a mistake and is only
 * recorded.
 *
 * Three further things are read from the same bytes: active content (script in an SVG, a
 * /Launch action in a PDF), a second complete format inside the first (a ZIP appended to a
 * GIF: the classic GIFAR), and, for archives, the entry list from the ZIP central
 * directory or the TAR headers, which is where path escapes, symlinks and compression
 * bombs are visible without ever unpacking anything.
 *
 * Nothing here unpacks, decompresses, re-encodes or rewrites: the bytes of a request are
 * never changed (REAL-24). Only a window is read - the first `headBytes` of each file and,
 * for an archive, the last `tailBytes` - so the cost of an upload is bounded whatever its
 * size.
 */

const { trimEndToAlnum } = require('../util');

const DEFAULTS = {
  headBytes: 32768,      // bytes kept from the start of each file part
  tailBytes: 32768,      // bytes kept from the end of a file that may be an archive
  fileSize: 0,           // per-file limit in bytes; 0 means "the request's upload limit"
  maxArchiveEntries: 2048,
  bombRatio: 200,        // uncompressed / compressed above which an archive is a bomb
  bombBytes: 268435456,  // ... and only above this much uncompressed data
  maxBufferedFiles: 4    // how many file parts of one request are buffered for inspection
};

/** Settings per firewall, keyed by that firewall's limits object. Nothing is held globally. */
const BOUND = new WeakMap();

/** The privacy module calls this once per firewall; without it the content checks stay off. */
function bind(limits, settings) {
  if (limits === null || typeof limits !== 'object') return;
  BOUND.set(limits, Object.assign({}, DEFAULTS, settings || {}));
}

function unbind(limits) { if (limits !== null && typeof limits === 'object') BOUND.delete(limits); }

/** @returns {object|null} the settings for this firewall, or null when the module is not in use */
function settingsFor(limits) {
  if (limits === null || typeof limits !== 'object') return null;
  return BOUND.get(limits) || null;
}

// ---------------------------------------------------------------------------------------------
// File signatures
// ---------------------------------------------------------------------------------------------

const b = (s) => Buffer.from(s, 'binary');

/** [kind, family, offset, magic] - checked in order, most specific first. */
const MAGIC = [
  ['png', 'image', 0, b('\x89PNG\r\n\x1a\n')],
  ['jpeg', 'image', 0, b('\xff\xd8\xff')],
  ['gif', 'image', 0, b('GIF87a')],
  ['gif', 'image', 0, b('GIF89a')],
  ['bmp', 'image', 0, b('BM')],
  ['tiff', 'image', 0, b('II\x2a\x00')],
  ['tiff', 'image', 0, b('MM\x00\x2a')],
  ['ico', 'image', 0, b('\x00\x00\x01\x00')],
  ['psd', 'image', 0, b('8BPS')],
  ['heic', 'image', 4, b('ftypheic')],
  ['avif', 'image', 4, b('ftypavif')],
  ['jxl', 'image', 0, b('\xff\x0a')],
  ['pdf', 'document', 0, b('%PDF-')],
  ['rtf', 'document', 0, b('{\\rtf')],
  ['ole', 'document', 0, b('\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1')],
  ['zip', 'archive', 0, b('PK\x03\x04')],
  ['zip', 'archive', 0, b('PK\x05\x06')],
  ['zip', 'archive', 0, b('PK\x07\x08')],
  ['gzip', 'archive', 0, b('\x1f\x8b')],
  ['bzip2', 'archive', 0, b('BZh')],
  ['xz', 'archive', 0, b('\xfd7zXZ\x00')],
  ['7z', 'archive', 0, b('7z\xbc\xaf\x27\x1c')],
  ['rar', 'archive', 0, b('Rar!\x1a\x07')],
  ['zstd', 'archive', 0, b('\x28\xb5\x2f\xfd')],
  ['cab', 'archive', 0, b('MSCF')],
  ['tar', 'archive', 257, b('ustar')],
  ['elf', 'executable', 0, b('\x7fELF')],
  ['pe', 'executable', 0, b('MZ')],
  ['macho', 'executable', 0, b('\xcf\xfa\xed\xfe')],
  ['macho', 'executable', 0, b('\xce\xfa\xed\xfe')],
  ['macho', 'executable', 0, b('\xfe\xed\xfa\xcf')],
  ['java-class', 'executable', 0, b('\xca\xfe\xba\xbe')],
  ['wasm', 'executable', 0, b('\x00asm')],
  ['dex', 'executable', 0, b('dex\n')],
  ['script', 'executable', 0, b('#!')],
  ['mp4', 'media', 4, b('ftyp')],
  ['matroska', 'media', 0, b('\x1a\x45\xdf\xa3')],
  ['ogg', 'media', 0, b('OggS')],
  ['flac', 'media', 0, b('fLaC')],
  ['mp3', 'media', 0, b('ID3')],
  ['riff', 'media', 0, b('RIFF')],
  ['sqlite', 'data', 0, b('SQLite format 3\x00')],
  ['woff', 'font', 0, b('wOFF')],
  ['woff2', 'font', 0, b('wOF2')],
  ['otf', 'font', 0, b('OTTO')],
  ['ttf', 'font', 0, b('\x00\x01\x00\x00\x00')]
];

/** What an extension says the file should be. */
const BY_EXT = new Map([
  ['png', ['png', 'image']], ['jpg', ['jpeg', 'image']], ['jpeg', ['jpeg', 'image']], ['jpe', ['jpeg', 'image']],
  ['gif', ['gif', 'image']], ['bmp', ['bmp', 'image']], ['tif', ['tiff', 'image']], ['tiff', ['tiff', 'image']],
  ['ico', ['ico', 'image']], ['webp', ['webp', 'image']], ['heic', ['heic', 'image']], ['avif', ['avif', 'image']],
  ['psd', ['psd', 'image']], ['svg', ['svg', 'markup']],
  ['pdf', ['pdf', 'document']], ['rtf', ['rtf', 'document']],
  ['doc', ['ole', 'document']], ['xls', ['ole', 'document']], ['ppt', ['ole', 'document']],
  ['docx', ['zip', 'archive']], ['xlsx', ['zip', 'archive']], ['pptx', ['zip', 'archive']], ['odt', ['zip', 'archive']],
  ['zip', ['zip', 'archive']], ['jar', ['zip', 'archive']], ['apk', ['zip', 'archive']], ['epub', ['zip', 'archive']],
  ['gz', ['gzip', 'archive']], ['tgz', ['gzip', 'archive']], ['bz2', ['bzip2', 'archive']], ['xz', ['xz', 'archive']],
  ['7z', ['7z', 'archive']], ['rar', ['rar', 'archive']], ['tar', ['tar', 'archive']], ['zst', ['zstd', 'archive']],
  ['mp4', ['mp4', 'media']], ['m4v', ['mp4', 'media']], ['mov', ['mp4', 'media']], ['mkv', ['matroska', 'media']],
  ['webm', ['matroska', 'media']], ['ogg', ['ogg', 'media']], ['oga', ['ogg', 'media']], ['flac', ['flac', 'media']],
  ['mp3', ['mp3', 'media']], ['wav', ['riff', 'media']], ['avi', ['riff', 'media']],
  ['html', ['html', 'markup']], ['htm', ['html', 'markup']], ['xhtml', ['html', 'markup']],
  ['xml', ['xml', 'markup']], ['json', ['json', 'text']], ['csv', ['text', 'text']], ['txt', ['text', 'text']],
  ['md', ['text', 'text']], ['log', ['text', 'text']], ['yml', ['text', 'text']], ['yaml', ['text', 'text']],
  ['exe', ['pe', 'executable']], ['dll', ['pe', 'executable']], ['so', ['elf', 'executable']],
  ['class', ['java-class', 'executable']], ['wasm', ['wasm', 'executable']],
  ['woff', ['woff', 'font']], ['woff2', ['woff2', 'font']], ['ttf', ['ttf', 'font']], ['otf', ['otf', 'font']],
  ['sqlite', ['sqlite', 'data']], ['db', ['sqlite', 'data']]
]);

/** What a declared content type says the file should be. */
const BY_TYPE = new Map([
  ['image/png', ['png', 'image']], ['image/jpeg', ['jpeg', 'image']], ['image/jpg', ['jpeg', 'image']],
  ['image/gif', ['gif', 'image']], ['image/bmp', ['bmp', 'image']], ['image/tiff', ['tiff', 'image']],
  ['image/webp', ['webp', 'image']], ['image/heic', ['heic', 'image']], ['image/avif', ['avif', 'image']],
  ['image/x-icon', ['ico', 'image']], ['image/vnd.microsoft.icon', ['ico', 'image']],
  ['image/svg+xml', ['svg', 'markup']],
  ['application/pdf', ['pdf', 'document']], ['application/rtf', ['rtf', 'document']], ['text/rtf', ['rtf', 'document']],
  ['application/msword', ['ole', 'document']], ['application/vnd.ms-excel', ['ole', 'document']],
  ['application/zip', ['zip', 'archive']], ['application/x-zip-compressed', ['zip', 'archive']],
  ['application/gzip', ['gzip', 'archive']], ['application/x-gzip', ['gzip', 'archive']],
  ['application/x-tar', ['tar', 'archive']], ['application/x-7z-compressed', ['7z', 'archive']],
  ['application/vnd.openxmlformats-officedocument.wordprocessingml.document', ['zip', 'archive']],
  ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', ['zip', 'archive']],
  ['application/vnd.openxmlformats-officedocument.presentationml.presentation', ['zip', 'archive']],
  ['video/mp4', ['mp4', 'media']], ['video/quicktime', ['mp4', 'media']], ['video/webm', ['matroska', 'media']],
  ['audio/mpeg', ['mp3', 'media']], ['audio/ogg', ['ogg', 'media']], ['audio/wav', ['riff', 'media']],
  ['audio/x-wav', ['riff', 'media']], ['audio/flac', ['flac', 'media']],
  ['text/html', ['html', 'markup']], ['application/xhtml+xml', ['html', 'markup']],
  ['text/xml', ['xml', 'markup']], ['application/xml', ['xml', 'markup']],
  ['application/json', ['json', 'text']], ['text/csv', ['text', 'text']], ['text/plain', ['text', 'text']],
  ['text/markdown', ['text', 'text']],
  ['font/woff', ['woff', 'font']], ['font/woff2', ['woff2', 'font']], ['font/ttf', ['ttf', 'font']],
  ['application/octet-stream', null]
]);

const SCRIPT_MARKERS = [
  '<script', '<?php', '<%@', '<jsp:', '<svg', 'javascript:', '<iframe', '<embed', '<object', '<!entity'
];

/** Families where a second format or a script marker can be executed by a browser or a server. */
const INERT = new Set(['image', 'media', 'font', 'data']);

function matches(buf, offset, magic) {
  if (buf.length < offset + magic.length) return false;
  for (let i = 0; i < magic.length; i++) if (buf[offset + i] !== magic[i]) return false;
  return true;
}

/** The leading bytes that are only whitespace or a byte-order mark. */
function textStart(buf) {
  let i = 0;
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) i = 3;
  while (i < buf.length && i < 64 && (buf[i] === 32 || buf[i] === 9 || buf[i] === 10 || buf[i] === 13)) i++;
  return i;
}

/**
 * What the bytes say this file is.
 * @param {Buffer} head the first bytes of the file
 * @returns {{kind: string, family: string}} kind 'unknown' when nothing matched
 */
function sniff(head) {
  if (!Buffer.isBuffer(head) || head.length === 0) return { kind: 'empty', family: 'empty' };
  for (let i = 0; i < MAGIC.length; i++) {
    const [kind, family, offset, magic] = MAGIC[i];
    if (!matches(head, offset, magic)) continue;
    if (kind === 'riff') {
      const tag = head.length >= 12 ? head.toString('latin1', 8, 12) : '';
      if (tag === 'WEBP') return { kind: 'webp', family: 'image' };
      if (tag === 'WAVE' || tag === 'AVI ') return { kind: 'riff', family: 'media' };
      return { kind: 'riff', family: 'media' };
    }
    return { kind, family };
  }
  // Text formats: decided from the first printable characters.
  const start = textStart(head);
  const window = head.toString('latin1', start, Math.min(head.length, start + 1024)).toLowerCase();
  if (window.startsWith('<?xml')) {
    if (window.indexOf('<svg') !== -1) return { kind: 'svg', family: 'markup' };
    if (window.indexOf('<!doctype html') !== -1 || window.indexOf('<html') !== -1) return { kind: 'html', family: 'markup' };
    return { kind: 'xml', family: 'markup' };
  }
  if (window.startsWith('<svg')) return { kind: 'svg', family: 'markup' };
  if (window.startsWith('<!doctype html') || window.startsWith('<html') || window.startsWith('<head') || window.startsWith('<body')) return { kind: 'html', family: 'markup' };
  if (window.startsWith('<?php')) return { kind: 'php', family: 'executable' };
  if (window.startsWith('<')) return { kind: 'xml', family: 'markup' };
  if (window.startsWith('{') || window.startsWith('[')) return { kind: 'json', family: 'text' };
  // Printable bytes with no signature: text.
  let printable = 0;
  const n = Math.min(head.length, 512);
  for (let i = 0; i < n; i++) {
    const c = head[i];
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126) || c >= 128) printable++;
  }
  if (printable / n > 0.95) return { kind: 'text', family: 'text' };
  return { kind: 'unknown', family: 'unknown' };
}

/** The extensions of a file name, lower case, last first. */
function extensions(filename) {
  const name = filename.toLowerCase();
  const slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
  const base = slash === -1 ? name : name.slice(slash + 1);
  const parts = base.split('.');
  const out = [];
  for (let i = parts.length - 1; i >= 1 && out.length < 4; i--) {
    const ext = trimEndToAlnum(parts[i]);
    if (ext.length !== 0 && ext.length <= 8) out.push(ext);
  }
  return out;
}

function typeOf(contentType) {
  if (typeof contentType !== 'string' || contentType.length === 0) return null;
  const semi = contentType.indexOf(';');
  const t = (semi === -1 ? contentType : contentType.slice(0, semi)).trim().toLowerCase();
  const hit = BY_TYPE.get(t);
  return hit === undefined ? null : hit;
}

// ---------------------------------------------------------------------------------------------
// File names
// ---------------------------------------------------------------------------------------------

const BIDI = /[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]/;
// A separate /g copy: a global regex carries lastIndex between .test() calls, so the pattern
// used to strip cannot be the one used to detect.
const BIDI_ALL = /[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]/g;
const RESERVED = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const UNSAFE_CHARS = /[\x00-\x1f\x7f<>:"|?*\\/]/g;

/**
 * The name a file can safely be stored under. The upload itself is never rewritten: this is
 * what the application should use when it writes the file down (FILE-02, FILE-04).
 * @returns {string}
 */
function safeName(filename) {
  let name = typeof filename === 'string' ? filename : String(filename || '');
  if (name.length === 0) return 'file';
  try { name = name.normalize('NFC'); } catch (_) { /* lone surrogates: use it as it came */ }
  const slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
  if (slash !== -1) name = name.slice(slash + 1);
  name = name.replace(BIDI_ALL, '').replace(UNSAFE_CHARS, '_').replace(/\s{1,40}/g, ' ').trim();
  name = name.replace(/^[.\s]{1,40}/, '').replace(/[.\s]{1,40}$/, '');
  if (name.length === 0) return 'file';
  if (RESERVED.test(name)) name = '_' + name;
  if (name.length > 100) {
    const dot = name.lastIndexOf('.');
    const ext = dot > 0 && name.length - dot <= 10 ? name.slice(dot) : '';
    name = name.slice(0, 100 - ext.length) + ext;
  }
  return name;
}

/**
 * What is wrong with a file name, if anything.
 * @returns {{id: string, detail: string}|null}
 */
function checkName(filename, settings) {
  if (typeof filename !== 'string') return null;
  if (BIDI.test(filename)) {
    return { id: 'upload.filename-masked', detail: 'bidirectional control characters in the name' };
  }
  const safe = safeName(filename);
  if (safe !== filename) {
    const exts = extensions(filename);
    const detail = exts.length > 1 ? 'stored name would be "' + safe.slice(0, 60) + '"' : 'stored name would be "' + safe.slice(0, 60) + '"';
    return { id: 'upload.filename-unsafe', detail, safe };
  }
  if (settings !== undefined && settings !== null && extensions(filename).length > 1) {
    const exts = extensions(filename);
    const inner = exts[1];
    if (BY_EXT.has(inner) && BY_EXT.get(inner)[1] !== BY_EXT.get(exts[0])?.[1]) {
      return { id: 'upload.double-extension', detail: filename.slice(0, 60) + ' claims ' + exts[0] + ' over ' + inner };
    }
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// Archives
// ---------------------------------------------------------------------------------------------

const EOCD = b('PK\x05\x06');
const CEN = b('PK\x01\x02');

function escapes(name) {
  if (name.length === 0) return false;
  if (name[0] === '/' || name[0] === '\\') return true;
  if (/^[A-Za-z]:[\\/]/.test(name)) return true;
  const parts = name.split(/[\\/]/);
  for (const p of parts) if (p === '..') return true;
  return false;
}

/**
 * Read a ZIP's central directory out of the end of the file.
 * @param {Buffer} tail the last bytes of the file
 * @param {number} size the whole file's size, or -1 when it is not known
 * @returns {{entries: Array<{name: string, size: number, compressed: number, symlink: boolean}>, declared: number, truncated: boolean}|null}
 */
function readZip(tail, size) {
  if (!Buffer.isBuffer(tail) || tail.length < 22) return null;
  let at = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail[i] === 0x50 && tail[i + 1] === 0x4b && tail[i + 2] === 0x05 && tail[i + 3] === 0x06) { at = i; break; }
  }
  if (at === -1) return null;
  const declared = tail.readUInt16LE(at + 10);
  const cdSize = tail.readUInt32LE(at + 12);
  const cdOffset = tail.readUInt32LE(at + 16);
  const entries = [];
  let start = -1;
  if (size >= 0 && cdOffset !== 0xffffffff) {
    const base = size - tail.length;
    if (cdOffset >= base) start = cdOffset - base;
  }
  if (start === -1 || start >= tail.length) {
    // The directory is outside the window: find it by its own signature instead.
    start = tail.indexOf(CEN);
    if (start === -1) return { entries, declared, truncated: true };
  }
  let p = start;
  let guard = 0;
  while (p + 46 <= tail.length && guard++ < 4096) {
    if (tail[p] !== 0x50 || tail[p + 1] !== 0x4b || tail[p + 2] !== 0x01 || tail[p + 3] !== 0x02) break;
    const nameLen = tail.readUInt16LE(p + 28);
    const extraLen = tail.readUInt16LE(p + 30);
    const commentLen = tail.readUInt16LE(p + 32);
    const external = tail.readUInt32LE(p + 38);
    const compressed = tail.readUInt32LE(p + 20);
    const uncompressed = tail.readUInt32LE(p + 24);
    const end = p + 46 + nameLen;
    if (end > tail.length) break;
    const name = tail.toString('utf8', p + 46, end);
    entries.push({ name, size: uncompressed, compressed, symlink: ((external >>> 16) & 0xf000) === 0xa000 });
    p = end + extraLen + commentLen;
  }
  return { entries, declared, truncated: entries.length < declared, cdSize };
}

/** Read the TAR headers that fall inside the window. */
function readTar(head) {
  const entries = [];
  let p = 0;
  let guard = 0;
  while (p + 512 <= head.length && guard++ < 512) {
    if (head[p] === 0) break;
    if (head.toString('latin1', p + 257, p + 262) !== 'ustar') break;
    let end = p;
    while (end < p + 100 && head[end] !== 0) end++;
    const name = head.toString('utf8', p, end);
    const octal = head.toString('latin1', p + 124, p + 135).replace(/[^0-7]/g, '');
    const size = octal.length === 0 ? 0 : parseInt(octal, 8);
    const type = String.fromCharCode(head[p + 156]);
    entries.push({ name, size, compressed: size, symlink: type === '1' || type === '2' });
    p += 512 + Math.ceil(size / 512) * 512;
  }
  return { entries, declared: entries.length, truncated: p + 512 <= head.length ? false : true };
}

const NESTED_EXT = /\.(?:zip|jar|war|apk|tar|gz|tgz|bz2|xz|7z|rar|zst)$/i;

/**
 * Judge an archive from its entry list.
 * @returns {{id: string, detail: string}|null}
 */
function checkArchive(listing, settings) {
  if (listing === null || listing.entries.length === 0) return null;
  let compressed = 0;
  let uncompressed = 0;
  let nested = 0;
  for (const e of listing.entries) {
    if (escapes(e.name)) return { id: 'upload.archive-path-escape', detail: 'entry "' + e.name.slice(0, 60) + '"' };
    if (e.symlink) return { id: 'upload.archive-symlink', detail: 'entry "' + e.name.slice(0, 60) + '" is a link' };
    if (NESTED_EXT.test(e.name)) nested++;
    compressed += e.compressed;
    uncompressed += e.size;
  }
  const count = Math.max(listing.declared, listing.entries.length);
  if (uncompressed > settings.bombBytes && compressed > 0 && uncompressed / compressed > settings.bombRatio) {
    return { id: 'upload.archive-bomb', detail: Math.round(uncompressed / compressed) + 'x to ' + Math.round(uncompressed / 1048576) + 'mb' };
  }
  if (count > settings.maxArchiveEntries) return { id: 'upload.archive-entries', detail: count + ' entries' };
  if (nested > 0) return { id: 'upload.archive-nested', detail: nested + ' archive(s) inside the archive' };
  return null;
}

// ---------------------------------------------------------------------------------------------
// The whole judgement of one file
// ---------------------------------------------------------------------------------------------

const PDF_LAUNCH = /\/(?:Launch|EmbeddedFile)\b/;
const PDF_SCRIPT = /\/(?:JavaScript|JS|OpenAction|AA)\b/;
const SVG_ACTIVE = /<script[\s>]|\son[a-z]{3,20}\s{0,8}=|javascript:|<foreignObject[\s>]|<use[^>]{0,200}xlink:href\s{0,8}=\s{0,8}["']?(?:https?:|data:)/i;
const HTML_ACTIVE = /<script[\s>]|\son[a-z]{3,20}\s{0,8}=|javascript:/i;

function detailOf(text, max) { return text.length > max ? text.slice(0, max) : text; }

/**
 * Inspect one uploaded file.
 * @param {{filename: string, contentType: string, head: Buffer, tail: Buffer|null, size: number}} file
 * @param {object} settings
 * @returns {{id: string, detail: string}|null} the strongest finding, or null
 */
function inspectFile(file, settings) {
  const head = file.head || Buffer.alloc(0);
  const name = typeof file.filename === 'string' ? file.filename : '';
  const found = sniff(head);
  const byExt = extensions(name).length !== 0 ? BY_EXT.get(extensions(name)[0]) : undefined;
  const byType = typeOf(file.contentType);
  const claimed = byExt || byType || null;
  const claimedFamily = claimed === null ? null : claimed[1];
  const window = head.toString('latin1', 0, Math.min(head.length, 8192)).toLowerCase();

  // 1. Bytes that are a program or a server-side script, under any name at all.
  if (found.family === 'executable' && claimedFamily !== 'executable') {
    return { id: 'upload.executable-content', detail: found.kind + ' bytes in "' + detailOf(name, 48) + '"' };
  }
  // 2. A server-side script inside something that is supposed to be inert.
  if (INERT.has(found.family) && window.indexOf('<?php') !== -1) {
    return { id: 'upload.executable-content', detail: 'php in a ' + found.kind };
  }
  // 3. A second complete format inside the first: GIFAR, PDF+ZIP, image with a ZIP appended.
  const poly = polyglot(found, head, file.tail, file.size);
  if (poly !== null) return poly;
  // 4. Active content in markup.
  if (found.kind === 'svg') {
    const text = head.toString('utf8', 0, Math.min(head.length, 65536));
    if (SVG_ACTIVE.test(text)) return { id: 'upload.svg-script', detail: 'script or event handler in an SVG' };
  } else if (found.kind === 'html') {
    const text = head.toString('utf8', 0, Math.min(head.length, 65536));
    if (HTML_ACTIVE.test(text)) return { id: 'upload.html-script', detail: 'script in an uploaded HTML file' };
  } else if (found.kind === 'pdf') {
    const text = head.toString('latin1', 0, Math.min(head.length, 65536));
    if (PDF_LAUNCH.test(text)) return { id: 'upload.pdf-launch', detail: 'a launch or embedded-file action in a PDF' };
    if (PDF_SCRIPT.test(text)) return { id: 'upload.pdf-script', detail: 'JavaScript in a PDF' };
  }
  // 5. Archives: the entry list says what unpacking would do.
  if (found.family === 'archive' && found.kind !== 'gzip' && found.kind !== 'bzip2' && found.kind !== 'xz' && found.kind !== 'zstd') {
    const listing = found.kind === 'tar' ? readTar(head) : readZip(file.tail || head, file.size);
    const verdict = checkArchive(listing, settings);
    if (verdict !== null) return verdict;
  }
  // 6. The declared type and the name against what was found.
  if (found.kind !== 'unknown' && found.kind !== 'empty') {
    if (claimed !== null && claimed[1] !== found.family) {
      // A browser decides what to do with a file by its type. Inert bytes under an active
      // name, or markup under an image name, is how a stored cross-site script starts.
      if (claimedFamily === 'image' && found.family === 'markup') {
        return { id: 'upload.disguised-type', detail: 'declared ' + claimed[0] + ', bytes are ' + found.kind };
      }
      return { id: 'upload.type-mismatch', detail: 'declared ' + claimed[0] + ', bytes are ' + found.kind };
    }
    if (claimed !== null && claimed[0] !== found.kind && claimed[1] === found.family) {
      return { id: 'upload.type-mismatch', detail: 'named ' + claimed[0] + ', bytes are ' + found.kind };
    }
  }
  // 7. Markup is read whole by whatever renders it, but only the first `headBytes` were read
  // here. A file that did not fit was not cleared by step 4: padding an SVG past the window
  // with a comment is otherwise enough to carry a script through an upload that reports clean.
  // Inert families are left alone - their risk is a polyglot or an embedded script, which the
  // app only executes when it is misconfigured, and refusing every image over the window would
  // refuse most real uploads. Raise `headBytes` for larger markup.
  if (found.family === 'markup' && file.size > head.length) {
    return { id: 'upload.unscannable', detail: found.kind + ' longer than the ' + head.length + ' bytes that are inspected' };
  }
  return null;
}

/** Two complete formats in one file. */
function polyglot(found, head, tail, size) {
  if (found.kind === 'empty' || found.kind === 'unknown') return null;
  // A ZIP end-of-central-directory at the end of something that is not a ZIP.
  if (found.family !== 'archive' && tail !== null && tail !== undefined && tail.length >= 22) {
    const at = tail.lastIndexOf(EOCD);
    if (at !== -1 && (size < 0 || size - tail.length + at > 0)) {
      return { id: 'upload.polyglot', detail: found.kind + ' with a zip archive appended' };
    }
  }
  if (found.kind !== 'pdf') {
    const first = head.indexOf('%PDF-', 0, 'latin1');
    if (first > 0 && first < 1024) return { id: 'upload.polyglot', detail: found.kind + ' that is also a pdf' };
  }
  if (INERT.has(found.family)) {
    const window = head.toString('latin1', 0, Math.min(head.length, 8192)).toLowerCase();
    for (const marker of SCRIPT_MARKERS) {
      if (window.indexOf(marker) !== -1) return { id: 'upload.script-in-image', detail: marker + ' inside a ' + found.kind };
    }
  }
  return null;
}

/**
 * What the content checks can find, and how sure each one is.
 *
 * Everything here is evidence from the bytes themselves, so it blocks - except the plain
 * disagreement between a name, a declared type and what the bytes turn out to be. People
 * rename files, browsers guess types, and a `.jpg` that is really a PNG is an everyday
 * accident, not an attack: that one is recorded and the team decides (`upload.type-mismatch`).
 */
const RULES = [
  { id: 'upload.file-too-large', title: 'one file past the per-file limit', spec: ['FILE-02'], certainty: 'confirmed', category: 'upload', status: 413, strikes: 1 },
  { id: 'upload.filename-masked', title: 'a file name that hides its real extension (bidi or control characters)', spec: ['FILE-02'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 5 },
  { id: 'upload.filename-unsafe', title: 'a file name with a path, a device name or control characters in it', spec: ['FILE-02'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 0 },
  { id: 'upload.double-extension', title: 'a file name whose inner extension is a server-side script', spec: ['FILE-02'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 2 },
  { id: 'upload.executable-content', title: 'bytes that are a program or a server-side script, under any name', spec: ['FILE-02', 'SIG-32'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 8 },
  { id: 'upload.disguised-type', title: 'markup under an image name: how a stored cross-site script starts', spec: ['FILE-02', 'SIG-32'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 5 },
  { id: 'upload.type-mismatch', title: 'the bytes are not the format the name and the declared type claim', spec: ['FILE-02'], certainty: 'app', weight: 15, category: 'upload', status: 400, strikes: 0 },
  { id: 'upload.polyglot', title: 'two complete file formats in one file', spec: ['FILE-02', 'SIG-32'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 8 },
  { id: 'upload.script-in-image', title: 'a script marker inside an image or a media file', spec: ['FILE-02', 'SIG-32'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 3 },
  { id: 'upload.svg-script', title: 'script or an event handler in an SVG', spec: ['FILE-02', 'SIG-32'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 5 },
  { id: 'upload.html-script', title: 'script in an uploaded HTML file', spec: ['FILE-02', 'SIG-32'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 0 },
  { id: 'upload.pdf-launch', title: 'a launch or embedded-file action in a PDF', spec: ['FILE-02'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 5 },
  { id: 'upload.pdf-script', title: 'JavaScript in a PDF', spec: ['FILE-02'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 0 },
  { id: 'upload.archive-path-escape', title: 'an archive entry that unpacks outside its folder', spec: ['FILE-02'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 8 },
  { id: 'upload.archive-symlink', title: 'a symbolic link inside an archive', spec: ['FILE-02'], certainty: 'confirmed', category: 'upload', status: 400, strikes: 2 },
  { id: 'upload.archive-bomb', title: 'an archive that expands far beyond its size', spec: ['FILE-02', 'DOS-05'], certainty: 'confirmed', category: 'dos', status: 413, strikes: 8 },
  { id: 'upload.archive-entries', title: 'an archive with more entries than the limit', spec: ['FILE-02', 'DOS-05'], certainty: 'confirmed', category: 'dos', status: 400, strikes: 2 },
  { id: 'upload.archive-nested', title: 'an archive inside an archive', spec: ['FILE-02'], certainty: 'app', weight: 15, category: 'upload', status: 400, strikes: 0 }
];

module.exports = {
  DEFAULTS, RULES, bind, unbind, settingsFor, sniff, extensions, typeOf, safeName, checkName,
  readZip, readTar, checkArchive, inspectFile, polyglot, BY_EXT, BY_TYPE
};
