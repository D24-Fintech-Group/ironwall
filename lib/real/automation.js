'use strict';

/**
 * Automation that is supposed to be there.
 *
 * Health checks from the server's own infrastructure, load-balancer probes and search-engine
 * crawlers are programs, and none of them is an attack. This file recognises them:
 *
 *   - a health check is a GET or HEAD of a health path from an address that is not on the
 *     internet (loopback, private, link-local, carrier-grade NAT) or from a range a cloud
 *     load balancer probes from;
 *   - a crawler is whoever the operator of that crawler says it is: the reverse DNS name of
 *     the address ends in the operator's domain, and that name resolves back to the address.
 *
 * The DNS lookups never happen while a request waits. The first request of a claimed crawler
 * is treated like anybody's; the answer is there for the next one and is kept for a day.
 */

const dnsPromises = require('node:dns/promises');
const { classify, parseIp, CidrSet } = require('../ip');
const { VERIFIABLE_CRAWLERS } = require('../scanner');

const HEALTH_PATHS = ['/health', '/healthz', '/ready', '/readyz', '/live', '/livez', '/ping', '/status'];
// Not somebody on the internet: the machine itself, the private network, the cluster, the provider's internal network.
const INFRA_CLASSES = new Set(['loopback', 'private', 'linklocal', 'cgnat']);
// Ranges cloud load balancers send their health probes from, as the providers document them. A snapshot:
// Google Cloud (https://cloud.google.com/load-balancing/docs/health-check-concepts#ip-ranges) and the Azure
// platform address (https://learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16).
const PROBE_RANGES_AS_OF = '2026-12-17';
const PROBE_RANGES = ['35.191.0.0/16', '130.211.0.0/22', '209.85.152.0/22', '209.85.204.0/22', '168.63.129.16/32'];
// What health checkers call themselves. Only read for an address inside a provider's documented
// probe range: a name is what a probe calls itself, never what makes it one.
const CHECKER_AGENT = /^(?:ELB-HealthChecker\/|GoogleHC\/|kube-probe\/|Consul Health Check|Envoy\/HC|HAProxy)/;

const DAY_MS = 86400000;
const RETRY_MS = 600000;
const MAX_TRACKED = 5000;
const MAX_IN_FLIGHT = 16;
const MAX_NAMES = 4;

// Search engines that document reverse DNS as the way to verify their crawler.
const SEARCH_CRAWLERS = {
  Googlebot: { operator: 'Google', dns: ['.googlebot.com', '.google.com', '.googleusercontent.com'] },
  bingbot: { operator: 'Microsoft', dns: ['.search.msn.com'] },
  YandexBot: { operator: 'Yandex', dns: ['.yandex.ru', '.yandex.net', '.yandex.com'] },
  Baiduspider: { operator: 'Baidu', dns: ['.baidu.com', '.baidu.jp'] },
  Applebot: { operator: 'Apple', dns: ['.applebot.apple.com'] },
  Slurp: { operator: 'Yahoo', dns: ['.crawl.yahoo.net'] },
  Yeti: { operator: 'Naver', dns: ['.naver.com'] },
  SeznamBot: { operator: 'Seznam', dns: ['.seznam.cz'] },
  PetalBot: { operator: 'Huawei', dns: ['.petalsearch.com'] },
  Sogou: { operator: 'Sogou', dns: ['.sogou.com'] }
};
// The token in the User-Agent (lower case) and the crawler it claims to be.
const SEARCH_TOKENS = [
  ['googlebot', 'Googlebot'], ['google-inspectiontool', 'Googlebot'], ['adsbot-google', 'Googlebot'], ['mediapartners-google', 'Googlebot'],
  ['storebot-google', 'Googlebot'], ['bingbot', 'bingbot'], ['adidxbot', 'bingbot'], ['msnbot', 'bingbot'],
  ['yandexbot', 'YandexBot'], ['yandeximages', 'YandexBot'], ['yandexmobilebot', 'YandexBot'], ['yandexrenderresourcesbot', 'YandexBot'],
  ['baiduspider', 'Baiduspider'], ['applebot', 'Applebot'], ['yahoo! slurp', 'Slurp'], ['yeti/', 'Yeti'], ['seznambot', 'SeznamBot'],
  ['petalbot', 'PetalBot'], ['sogou web spider', 'Sogou']
];

/** Every crawler whose claim can be checked: name -> { operator, dns: string[], ranges: CidrSet|null }. */
function crawlerTable() {
  const table = new Map();
  const tokens = new Map();
  for (const name of Object.keys(SEARCH_CRAWLERS)) table.set(name, { operator: SEARCH_CRAWLERS[name].operator, dns: SEARCH_CRAWLERS[name].dns, ranges: null });
  for (const [token, name] of SEARCH_TOKENS) tokens.set(token, name);
  for (const name of Object.keys(VERIFIABLE_CRAWLERS)) {
    const c = VERIFIABLE_CRAWLERS[name];
    // A token that only appears in robots.txt never sends a request; without a name or a range there is nothing to check.
    if (c.robotsOnly === true || (c.dns.length === 0 && c.ranges.length === 0)) continue;
    table.set(name, { operator: c.operator, dns: c.dns, ranges: c.ranges.length === 0 ? null : new CidrSet(c.ranges) });
    tokens.set(name.toLowerCase(), name);
  }
  // Longest first, so that "claude-searchbot" is not read as a shorter name it contains.
  const alternatives = [...tokens.keys()].sort((a, b) => b.length - a.length).map((t) => t.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&'));
  return { table, tokens, pattern: new RegExp(alternatives.join('|'), 'i') };
}

class Automation {
  /**
   * @param {object} guard
   * @param {{healthPaths: string[], crawlers: boolean, resolver: object|null, dnsTimeoutMs: number}} settings
   */
  constructor(guard, settings) {
    this.guard = guard;
    this.healthPaths = new Set();
    for (const p of HEALTH_PATHS.concat(settings.healthPaths)) { this.healthPaths.add(p); this.healthPaths.add(p + '/'); }
    this.probeRanges = new CidrSet(PROBE_RANGES);
    this.crawlers = settings.crawlers;
    const t = crawlerTable();
    this.table = t.table;
    this.tokens = t.tokens;
    this.pattern = t.pattern;
    this.timeoutMs = settings.dnsTimeoutMs;
    this.resolver = settings.resolver;
    /** "name|address" -> { state: 'pending'|'verified'|'spoofed'|'unknown', until } */
    this.checked = new Map();
    this.inFlight = 0;
    this.counters = { health: 0, probes: 0, uptime: 0, crawlersVerified: 0, crawlersSpoofed: 0, lookups: 0, lookupFailures: 0 };
  }

  /**
   * Is this request a health check or a load-balancer probe?
   * @returns {''|'health'|'probe'|'uptime'} 'uptime' is a health path asked for from the internet: recognised, still counted
   */
  probe(ctx) {
    const req = ctx.req;
    const onHealthPath = this.healthPaths.has(ctx.pathLower);
    const ip = ctx.ipObj;
    if (ip === null || ip === undefined) return '';
    const cls = classify(ip);
    if (cls === 'public') {
      if (this.probeRanges.hasParsed(ip)) {
        if (onHealthPath || CHECKER_AGENT.test(req.headers['user-agent'] || '')) { this.counters.probes++; return 'probe'; }
        return '';
      }
      if (onHealthPath) { this.counters.uptime++; return 'uptime'; }
      return '';
    }
    if (!INFRA_CLASSES.has(cls)) return '';
    if (onHealthPath) { this.counters.health++; return 'health'; }
    // Nothing else here. What this returns takes the request out of the rate limits and out of
    // ban accrual, and the only part of a request left to decide on would be the User-Agent -
    // which the caller writes, and "cgnat" is a class a caller can arrive from. A load balancer
    // that probes another path is named in real.healthPaths, where the operator decides it.
    return '';
  }

  /** The crawler a User-Agent claims to be, or null. */
  claim(ua) {
    const m = this.pattern.exec(ua);
    if (m === null) return null;
    const name = this.tokens.get(m[0].toLowerCase());
    return name === undefined ? null : name;
  }

  /**
   * What is known about a claim. Starts the check in the background when nothing is known yet.
   * @returns {'verified'|'spoofed'|'unknown'}
   */
  status(name, ctx) {
    const ip = ctx.ipObj;
    // A claim from inside the network is somebody testing; there is no public name to look up.
    if (ip === null || ip === undefined || classify(ip) !== 'public') return 'unknown';
    const entry = this.table.get(name);
    if (entry === undefined) return 'unknown';
    if (entry.ranges !== null && entry.ranges.hasParsed(ip)) return 'verified';
    if (entry.dns.length === 0) return 'unknown'; // the published ranges are a snapshot: outside them proves nothing
    const key = name + '|' + ip.s;
    const known = this.checked.get(key);
    if (known !== undefined) {
      if (known.state === 'pending' || ctx.now < known.until) return known.state === 'pending' ? 'unknown' : known.state;
      this.checked.delete(key);
    }
    if (this.inFlight >= MAX_IN_FLIGHT) return 'unknown';
    if (this.checked.size >= MAX_TRACKED) this.checked.delete(this.checked.keys().next().value);
    this.checked.set(key, { state: 'pending', until: ctx.now + RETRY_MS });
    this.inFlight++;
    const parsed = ip;
    setImmediate(() => {
      this._verify(entry, parsed).then((state) => this._settle(key, state), () => this._settle(key, 'unknown'));
    });
    return 'unknown';
  }

  _settle(key, state) {
    this.inFlight--;
    const now = Date.now();
    if (state === 'verified') this.counters.crawlersVerified++;
    else if (state === 'spoofed') this.counters.crawlersSpoofed++;
    else this.counters.lookupFailures++;
    // An answer is good for a day. No answer (our own resolver failed) is asked again after ten minutes.
    this.checked.set(key, { state, until: now + (state === 'unknown' ? RETRY_MS : DAY_MS) });
  }

  _resolver() {
    if (this.resolver === null) this.resolver = new dnsPromises.Resolver({ timeout: this.timeoutMs, tries: 2 });
    return this.resolver;
  }

  _timed(promise) {
    let timer = null;
    const limit = new Promise((resolve, reject) => {
      timer = setTimeout(() => { const e = new Error('DNS lookup timed out'); e.code = 'ETIMEOUT'; reject(e); }, this.timeoutMs * 3);
      if (typeof timer.unref === 'function') timer.unref();
    });
    return Promise.race([promise, limit]).finally(() => clearTimeout(timer));
  }

  /**
   * Forward-confirmed reverse DNS.
   * @param {{dns: string[]}} entry
   * @param {object} ip a parsed address
   * @returns {Promise<'verified'|'spoofed'|'unknown'>}
   */
  async _verify(entry, ip) {
    const resolver = this._resolver();
    this.counters.lookups++;
    let names;
    try {
      names = await this._timed(resolver.reverse(ip.s));
    } catch (e) {
      // No name at all: a real crawler always has one. Anything else is our resolver's trouble, not evidence.
      return e !== null && typeof e === 'object' && (e.code === 'ENOTFOUND' || e.code === 'ENODATA') ? 'spoofed' : 'unknown';
    }
    if (!Array.isArray(names)) return 'unknown';
    let failed = false;
    for (let i = 0; i < names.length && i < MAX_NAMES; i++) {
      let host = String(names[i]).toLowerCase();
      if (host.charCodeAt(host.length - 1) === 46) host = host.slice(0, -1);
      if (host.length > 253 || !entry.dns.some((suffix) => host.endsWith(suffix) && host.length > suffix.length)) continue;
      try {
        // The name must lead back to the address: anybody can give their own address a name in somebody else's domain.
        const addresses = await this._timed(ip.v === 4 ? resolver.resolve4(host) : resolver.resolve6(host));
        if (Array.isArray(addresses)) {
          for (const a of addresses) { const p = parseIp(String(a)); if (p !== null && p.s === ip.s) return 'verified'; }
        }
      } catch (e) {
        if (!(e !== null && typeof e === 'object' && (e.code === 'ENOTFOUND' || e.code === 'ENODATA'))) failed = true;
      }
    }
    return failed ? 'unknown' : 'spoofed';
  }

  sweep(now) {
    for (const [key, entry] of this.checked) if (entry.state !== 'pending' && now >= entry.until) this.checked.delete(key);
  }
}

module.exports = { Automation, crawlerTable, HEALTH_PATHS, PROBE_RANGES, PROBE_RANGES_AS_OF, SEARCH_CRAWLERS, INFRA_CLASSES, DAY_MS, RETRY_MS };
