'use strict';

/**
 * Bulk extraction: downloads, exports and scraping (DL).
 *
 * Taking data out is not an attack payload, so none of this blocks on certainty. It counts:
 * files and bytes per client and per account, how many downloads one client has open at
 * once, exports per account per day, and the shape of a visit - walking identifiers in
 * order, loading no page assets, keeping steady intervals - which is what a scraper looks
 * like and a reader does not.
 */

const { WindowCounter, Gauge } = require('../ratelimit');

// Paths that are a file to take away, not a page. Bounded alternatives, anchored at the end.
const DOC_EXT = /\.(?:pdf|csv|tsv|xlsx?|docx?|pptx?|zip|gz|tgz|tar|7z|rar|sql|bak|dump|ndjson|parquet)$/;
const ASSET_EXT = /\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|mp4|webm|mp3)$/;
const DOWNLOAD_WORD = /\/(?:download|downloads|attachment|attachments|file|files|export|exports|report|reports|statement|statements|backup|dump|bulk)(?:\/|$)/;
const EXPORT_WORD = /\/(?:export|exports|report|reports|statement|statements|backup|dump|bulk|batch)(?:\/|$)/;
const EXPORT_QUERY = /(?:^|&)(?:format|export|download|output)=(?:csv|tsv|xlsx?|pdf|json|ndjson|zip|xml)(?:&|$)/;
const FILE_TYPE = /^(?:application\/(?:octet-stream|pdf|zip|gzip|x-tar|vnd\.ms-excel|vnd\.openxmlformats|x-ndjson|sql)|text\/csv|text\/tab-separated-values)/;
const ATTACHMENT = /^attachment/i;

/** A request that is going to produce a file, as far as the path says, before anything ran. */
function wantsFile(pathLower) {
  return DOC_EXT.test(pathLower) || DOWNLOAD_WORD.test(pathLower);
}

function isAsset(pathLower) {
  return ASSET_EXT.test(pathLower);
}

/** A request for a report or a data export, which costs the application far more than a page. */
function isExport(pathLower, query) {
  if (EXPORT_WORD.test(pathLower)) return true;
  return query.length !== 0 && query.length < 2048 && EXPORT_QUERY.test(query.toLowerCase());
}

/** What the response turned out to be: a file to take away. */
function fileResponse(res) {
  const d = res.getHeader('content-disposition');
  if (typeof d === 'string' && ATTACHMENT.test(d)) return true;
  const t = res.getHeader('content-type');
  return typeof t === 'string' && FILE_TYPE.test(t);
}

/** Bytes this response put on the wire, as exactly as the integration allows. 0 when unknown. */
function bytesOf(res, before) {
  const sock = res.socket;
  if (sock !== undefined && sock !== null && typeof sock.bytesWritten === 'number' && before >= 0) {
    const delta = sock.bytesWritten - before;
    // One socket carries many HTTP/2 streams: a negative or absurd delta means it is not ours.
    if (delta >= 0 && delta < 0x40000000) return delta;
  }
  const len = res.getHeader('content-length');
  const n = typeof len === 'string' ? Number(len) : (typeof len === 'number' ? len : 0);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/** The identifier at the end of a path, for walk detection. -1 when there is none. */
function trailingId(pathLower) {
  const end = pathLower.length;
  let i = end;
  while (i > 0 && pathLower.charCodeAt(i - 1) >= 48 && pathLower.charCodeAt(i - 1) <= 57) i--;
  if (i === end || i === 0 || end - i > 12) return -1;
  if (pathLower.charCodeAt(i - 1) !== 47 && pathLower.charCodeAt(i - 1) !== 61) return -1; // after "/" or "="
  return Number(pathLower.slice(i, end));
}

/**
 * Walking identifiers in order: /invoices/1001, /invoices/1002, ...
 * @returns {number} how long the current run is
 */
function walk(rec, tmpl, id) {
  if (id < 0 || tmpl === '') { return rec.run; }
  if (rec.tmpl !== tmpl) { rec.tmpl = tmpl; rec.lastId = id; rec.step = 0; rec.run = 1; return 1; }
  const step = id - rec.lastId;
  rec.lastId = id;
  if (step === 0) return rec.run;
  if (rec.step !== 0 && step === rec.step) rec.run++;
  else { rec.step = step; rec.run = Math.abs(step) <= 50 ? 2 : 1; }
  return rec.run;
}

class Extraction {
  /**
   * @param {object} s resolved settings
   */
  constructor(s) {
    this.s = s;
    const keys = s.maxActors;
    this.files = new WindowCounter(s.downloadWindowMs, keys);
    this.exports = new WindowCounter(s.exportWindowMs, keys);
    this.bytes = new WindowCounter(s.volumeWindowMs, keys);
    this.records = new WindowCounter(s.volumeWindowMs, keys);
    this.live = new Gauge(keys, 300000);
    this.counters = { files: 0, exports: 0, bytes: 0, records: 0 };
  }

  sweep(now) {
    this.files.sweep(now);
    this.exports.sweep(now);
    this.bytes.sweep(now);
    this.records.sweep(now);
    this.live.sweep(now);
  }
}

module.exports = {
  Extraction, wantsFile, isAsset, isExport, fileResponse, bytesOf, trailingId, walk,
  DOC_EXT, ASSET_EXT
};
