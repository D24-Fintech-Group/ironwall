'use strict';

/**
 * IP address parsing, classification and CIDR sets. Pure JavaScript, no lookups.
 */

/** @returns {number} unsigned 32-bit value, or -1 when `s` is not a strict dotted-quad */
function parseV4(s) {
  let n = 0;
  let part = 0;
  let digits = 0;
  let dots = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 48 && c <= 57) {
      if (digits === 1 && part === 0) return -1; // leading zero
      part = part * 10 + (c - 48);
      if (++digits > 3 || part > 255) return -1;
    } else if (c === 46) {
      if (digits === 0 || ++dots > 3) return -1;
      n = n * 256 + part; part = 0; digits = 0;
    } else return -1;
  }
  if (dots !== 3 || digits === 0) return -1;
  return n * 256 + part;
}

function hexGroup(s) {
  if (s.length === 0 || s.length > 4) return -1;
  let v = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    let d;
    if (c >= 48 && c <= 57) d = c - 48;
    else if (c >= 97 && c <= 102) d = c - 87;
    else if (c >= 65 && c <= 70) d = c - 55;
    else return -1;
    v = v * 16 + d;
  }
  return v;
}

/** @returns {number[]|null} eight 16-bit groups */
function parseV6(s) {
  if (s.length < 2 || s.length > 45) return null;
  const dbl = s.indexOf('::');
  if (dbl !== -1 && s.indexOf('::', dbl + 1) !== -1) return null;
  const parseSide = (side) => {
    if (side === '') return [];
    const parts = side.split(':');
    const out = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (i === parts.length - 1 && p.indexOf('.') !== -1) {
        const v4 = parseV4(p);
        if (v4 === -1) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        const g = hexGroup(p);
        if (g === -1) return null;
        out.push(g);
      }
    }
    return out;
  };
  let groups;
  if (dbl === -1) {
    groups = parseSide(s);
    if (groups === null || groups.length !== 8) return null;
  } else {
    const head = parseSide(s.slice(0, dbl));
    const tail = parseSide(s.slice(dbl + 2));
    if (head === null || tail === null || head.length + tail.length > 7) return null;
    groups = head.concat(new Array(8 - head.length - tail.length).fill(0), tail);
  }
  return groups;
}

function v4ToString(n) {
  return ((n >>> 24) & 255) + '.' + ((n >>> 16) & 255) + '.' + ((n >>> 8) & 255) + '.' + (n & 255);
}

/**
 * Parse any textual IP form into a canonical object.
 * IPv4-mapped IPv6 ("::ffff:1.2.3.4") is returned as IPv4. Zone ids, brackets and ports are stripped.
 * @returns {{v: 4, n: number, s: string}|{v: 6, g: number[], s: string}|null}
 */
function parseIp(input) {
  if (typeof input !== 'string') return null;
  let s = input.trim();
  if (s.length === 0 || s.length > 64) return null;
  if (s.charCodeAt(0) === 91) { // [v6]:port
    const end = s.indexOf(']');
    if (end === -1) return null;
    s = s.slice(1, end);
  } else if (s.indexOf(':') === -1 || (s.indexOf('.') !== -1 && s.indexOf(':') === s.lastIndexOf(':') && s.indexOf('::') === -1)) {
    // IPv4, possibly with ":port"
    const c = s.indexOf(':');
    if (c !== -1) s = s.slice(0, c);
  }
  const z = s.indexOf('%');
  if (z !== -1) s = s.slice(0, z);
  if (s.indexOf(':') === -1) {
    const n = parseV4(s);
    return n === -1 ? null : { v: 4, n, s: v4ToString(n) };
  }
  const g = parseV6(s);
  if (g === null) return null;
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
    const n = ((g[6] << 16) | g[7]) >>> 0;
    return { v: 4, n, s: v4ToString(n) };
  }
  return { v: 6, g, s: g.map((x) => x.toString(16)).join(':') };
}

/** Canonical string for an address, or '' when it cannot be parsed. */
function normalizeIp(input) {
  const p = parseIp(input);
  return p === null ? '' : p.s;
}

/** Key used for rate limits and bans: the address for IPv4, the /64 network for IPv6. */
function rateKey(p) {
  if (p === null) return 'unknown';
  if (p.v === 4) return p.s;
  return p.g[0].toString(16) + ':' + p.g[1].toString(16) + ':' + p.g[2].toString(16) + ':' + p.g[3].toString(16) + '::/64';
}

function classifyV4(n) {
  const a = n >>> 24;
  const b = (n >>> 16) & 255;
  if (a === 0) return 'unspecified';
  if (a === 10) return 'private';
  if (a === 127) return 'loopback';
  if (a === 169 && b === 254) return n === 0xa9fea9fe ? 'metadata' : 'linklocal';
  if (a === 172 && b >= 16 && b <= 31) return 'private';
  if (a === 192 && b === 168) return 'private';
  if (a === 100 && b >= 64 && b <= 127) return n === 0x646464c8 ? 'metadata' : 'cgnat';
  if (a === 192 && b === 0 && ((n >>> 8) & 255) === 0) return 'reserved';
  if (a === 192 && b === 0 && ((n >>> 8) & 255) === 2) return 'documentation';
  if (a === 198 && (b === 18 || b === 19)) return 'benchmark';
  if (a === 198 && b === 51 && ((n >>> 8) & 255) === 100) return 'documentation';
  if (a === 203 && b === 0 && ((n >>> 8) & 255) === 113) return 'documentation';
  if (a >= 224 && a <= 239) return 'multicast';
  if (a >= 240) return 'reserved';
  return 'public';
}

/**
 * @returns {'public'|'private'|'loopback'|'linklocal'|'cgnat'|'metadata'|'multicast'|'unspecified'|'reserved'|'documentation'|'benchmark'|'invalid'}
 */
function classify(p) {
  if (p === null) return 'invalid';
  if (p.v === 4) return classifyV4(p.n);
  const g = p.g;
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    if (g[6] === 0 && g[7] === 0) return 'unspecified';
    if (g[6] === 0 && g[7] === 1) return 'loopback';
    return classifyV4(((g[6] << 16) | g[7]) >>> 0); // IPv4-compatible (deprecated) form
  }
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return classifyV4(((g[6] << 16) | g[7]) >>> 0); // NAT64
  if (g[0] === 0x2002) return classifyV4(((g[1] << 16) | g[2]) >>> 0); // 6to4
  if (g[0] === 0xfd00 && g[1] === 0xec2 && g[7] === 0x254) return 'metadata';
  if ((g[0] & 0xfe00) === 0xfc00) return 'private';
  if ((g[0] & 0xffc0) === 0xfe80) return 'linklocal';
  if ((g[0] & 0xff00) === 0xff00) return 'multicast';
  if (g[0] === 0x2001 && g[1] === 0xdb8) return 'documentation';
  return 'public';
}

/** Set of addresses and CIDR ranges. Lookups are linear in the number of ranges, which is small in practice. */
class CidrSet {
  constructor(list) {
    this.v4 = [];
    this.v6 = [];
    this.size = 0;
    if (list) for (const item of list) this.add(item);
  }

  add(spec) {
    const s = String(spec).trim();
    const slash = s.indexOf('/');
    const p = parseIp(slash === -1 ? s : s.slice(0, slash));
    if (p === null) throw new TypeError('ironwall: invalid IP address or range ' + JSON.stringify(spec));
    let bits = slash === -1 ? (p.v === 4 ? 32 : 128) : Number(s.slice(slash + 1));
    if (!Number.isInteger(bits) || bits < 0 || bits > (p.v === 4 ? 32 : 128)) throw new TypeError('ironwall: invalid prefix length in ' + JSON.stringify(spec));
    if (p.v === 4) {
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
      this.v4.push((p.n & mask) >>> 0, mask);
    } else {
      this.v6.push({ g: p.g, bits });
    }
    this.size++;
    return this;
  }

  /** @param {object|null} p result of parseIp */
  hasParsed(p) {
    if (p === null) return false;
    if (p.v === 4) {
      const v4 = this.v4;
      const n = p.n;
      for (let i = 0; i < v4.length; i += 2) if (((n & v4[i + 1]) >>> 0) === v4[i]) return true;
      return false;
    }
    const g = p.g;
    outer: for (let i = 0; i < this.v6.length; i++) {
      const r = this.v6[i];
      let bits = r.bits;
      for (let k = 0; k < 8 && bits > 0; k++) {
        if (bits >= 16) { if (g[k] !== r.g[k]) continue outer; bits -= 16; } else {
          const mask = (0xffff << (16 - bits)) & 0xffff;
          if ((g[k] & mask) !== (r.g[k] & mask)) continue outer;
          bits = 0;
        }
      }
      return true;
    }
    return false;
  }

  has(ip) { return this.hasParsed(typeof ip === 'string' ? parseIp(ip) : ip); }
}

// Published at https://www.cloudflare.com/ips/ ; verified on the date below. Override with your own list if it changes.
const CLOUDFLARE_AS_OF = '2026-12-16';
const CLOUDFLARE_RANGES = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
  '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
  '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
  '2a06:98c0::/29', '2c0f:f248::/32'
];
const LOOPBACK_RANGES = ['127.0.0.0/8', '::1/128'];
const PRIVATE_RANGES = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10'].concat(LOOPBACK_RANGES);

const CLOUDFLARE_SET = new CidrSet(CLOUDFLARE_RANGES);
// Address classes that are not somebody on the internet: normally a proxy, a load balancer or an
// internal service. Carrier-grade NAT (100.64.0.0/10) is deliberately not one of them: mobile and
// some fixed-line networks hand it to real clients, who need rate limits, strikes and bans like anyone else.
const INTERNAL_CLASSES = new Set(['private', 'loopback', 'linklocal', 'unspecified', 'invalid']);
/** Is this address private, loopback or otherwise not a public client address? */
function isInternal(p) { return INTERNAL_CLASSES.has(classify(p)); }

module.exports = {
  parseIp, parseV4, parseV6, normalizeIp, rateKey, classify, CidrSet, isInternal,
  CLOUDFLARE_RANGES, CLOUDFLARE_SET, CLOUDFLARE_AS_OF, LOOPBACK_RANGES, PRIVATE_RANGES
};
