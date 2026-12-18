'use strict';

/**
 * The HTTP envelope, as far as lib/protocol.js does not already judge it.
 *
 * lib/protocol.js refuses the classic smuggling pairs (Content-Length with Transfer-Encoding,
 * a transfer coding other than chunked, a body on a bodyless method, a malformed Expect) and
 * duplicates of Host, Content-Length, Transfer-Encoding, Content-Type, Authorization, Origin,
 * Content-Encoding, Expect and Upgrade. What is left, and what this file adds:
 *
 *   - duplicates of the other headers that may appear once. Node keeps the first value of
 *     some of them (User-Agent, Referer) and joins others, a cache or proxy in front may
 *     take the second: one request then means two things.
 *   - the size of the whole header block, not only of one value. Node's own cap is 16 KiB
 *     and is often raised with --max-http-header-size; HTTP/2 has none of its own here.
 *   - framing fields that cannot belong to the protocol version the request arrived on.
 *   - a ceiling on how far a compressed body may inflate, relative to what it declares.
 */

// Headers that may appear once. A second copy is not something a client does.
const SINGLETON = new Set([
  'referer', 'user-agent', 'from', 'date', 'range', 'if-modified-since', 'if-unmodified-since',
  'if-range', 'max-forwards', 'content-md5', 'proxy-authorization', 'cookie2', 'content-location'
]);

// Per-hop fields. They exist in HTTP/1 only; in HTTP/2 and HTTP/3 a message carrying one is malformed.
const HOP_FIELDS = ['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade'];

/**
 * Framing that does not match the protocol version the request arrived on.
 * @returns {string|null} what is wrong, short enough for a log line
 */
function framingIssue(req) {
  const h = req.headers;
  const major = req.httpVersionMajor;
  if (major >= 2) {
    for (let i = 0; i < HOP_FIELDS.length; i++) {
      if (h[HOP_FIELDS[i]] !== undefined) return HOP_FIELDS[i] + ' on HTTP/' + major;
    }
  } else if (major === 1 && req.httpVersionMinor === 0) {
    // HTTP/1.0 has no chunked encoding and no 100-continue: either one is aimed at whatever
    // sits in front and reads the message differently.
    if (h['transfer-encoding'] !== undefined) return 'transfer-encoding on HTTP/1.0';
    if (h.expect !== undefined) return 'expect on HTTP/1.0';
  }
  const te = h.te;
  // TE names the transfer codings the client accepts in a response. "chunked" is not one of
  // them; it is written there to make a proxy re-frame the request body.
  // The whole value is examined. It used to be skipped once it passed 200 characters, so padding
  // the header was enough to smuggle the coding past; the pattern is a fixed literal and linear,
  // and the length is already bounded by the server's own header limit.
  if (te !== undefined && /chunked/i.test(String(te))) return 'TE: chunked';
  return null;
}

/**
 * Lower the limit on this request's body so that a compressed body cannot inflate further
 * than `maxRatio` times what it declared. The absolute limit (limits.body) still applies;
 * this only ever tightens it, and never below `minInflated`, which keeps small bodies that
 * compress very well (repetitive JSON) working.
 */
function compressionCap(ctx, settings) {
  const h = ctx.req.headers;
  if (h['content-encoding'] === undefined) return;
  const cl = h['content-length'];
  if (cl === undefined) return; // nothing declared: the absolute cap is all there is
  const declared = Number(cl);
  if (!(declared > 0)) return;
  const cap = Math.max(settings.minInflatedBytes, declared * settings.maxCompressionRatio);
  if (cap < ctx.bodyLimit) ctx.bodyLimit = cap;
}

/**
 * @returns {object|null} a finding, or null when the envelope is well-formed
 */
function check(ctx, settings) {
  const req = ctx.req;
  const raw = req.rawHeaders;
  if (raw !== undefined && raw !== null && raw.length !== 0) {
    // The request line plus every "Name: value CRLF", as the bytes a parser in front had to hold.
    let bytes = (req.method === undefined ? 0 : req.method.length) + (req.url === undefined ? 0 : req.url.length) + 12;
    let seen = null;
    for (let i = 0; i < raw.length; i += 2) {
      const name = raw[i];
      const value = raw[i + 1];
      bytes += name.length + (typeof value === 'string' ? value.length : 0) + 4;
      const lower = name.toLowerCase();
      if (SINGLETON.has(lower)) {
        if (seen === null) seen = new Set();
        if (seen.has(lower)) return { id: 'web.duplicate-header', status: 400, strikes: 3, detail: lower };
        seen.add(lower);
      }
    }
    if (bytes > settings.maxHeaderBytes) {
      return { id: 'web.header-block-oversize', status: 431, strikes: 2, detail: bytes + ' bytes of headers' };
    }
  }
  const issue = framingIssue(req);
  if (issue !== null) return { id: 'web.framing-mismatch', status: 400, strikes: 5, detail: issue };
  compressionCap(ctx, settings);
  return null;
}

module.exports = { check, framingIssue, compressionCap, SINGLETON };
