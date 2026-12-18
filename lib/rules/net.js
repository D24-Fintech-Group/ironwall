'use strict';

/**
 * Request-forgery, directory-service and object-model signatures:
 * SSRF targets, LDAP and XPath injection, prototype pollution.
 */

const { LOC } = require('../loc');
const { parseV4, parseIp, classify } = require('../ip');

// The address classes here are the textual half of what lib/ip.js classifies numerically: a rule sees
// only the characters, so it has to recognise every notation the same address can be written in.
// IPv6 literals: loopback, the unspecified address, IPv4-mapped forms with or without leading zero
// groups, the NAT64 and 6to4 prefixes wrapped around an internal IPv4, unique-local and link-local.
const INTERNAL_V6 = '\\[(?:::1?|0{0,4}(?::0{0,4}){1,6}:0{0,3}1' +
  '|(?:::|0{1,4}(?::0{1,4}){0,5}::?)ffff:(?:(?:127\\.|10\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.|169\\.254\\.|0\\.)[\\d.]{1,12}|7f[0-9a-f]{2}:[0-9a-f]{1,4}|0?a[0-9a-f]{2}:[0-9a-f]{1,4}|c0a8:[0-9a-f]{1,4}|a9fe:a9fe)' +
  '|64:ff9b::(?:[0-9a-f]{1,4}:){0,2}(?:7f[0-9a-f]{2}:[0-9a-f]{1,4}|(?:127\\.|10\\.|192\\.168\\.|169\\.254\\.)[\\d.]{1,12})' +
  '|2002:(?:7f[0-9a-f]{2}|0?a[0-9a-f]{2}|c0a8|a9fe|ac1[0-9a-f]):[0-9a-f:.]{0,30}' +
  '|f[cd][0-9a-f]{2}:[0-9a-f:]{1,40}|fe[89ab][0-9a-f]:[0-9a-f:%.\\w]{1,40})\\]';

const INTERNAL_HOST = '(?:localhost|127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|0\\.0\\.0\\.0|0(?![\\dx.])|0x7f[0-9a-f.]{0,12}|0177\\.[0-7.]{1,12}|017700000001|2130706433|127\\.1|127\\.0\\.1' +
  '|' + INTERNAL_V6 +
  '|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|169\\.254\\.\\d{1,3}\\.\\d{1,3}|100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.\\d{1,3}\\.\\d{1,3}' +
  // octets mixed between decimal, hex and octal ("127.0.0x1", "192.168.0x1.1")
  '|(?:10|127)\\.[0-9a-fx.]{1,16}|192\\.168\\.[0-9a-fx.]{1,12}' +
  '|[\\w.-]{1,60}\\.(?:internal|local|localhost|localdomain|lan|intranet|corp|home\\.arpa|nip\\.io|sslip\\.io|xip\\.io|lvh\\.me|localtest\\.me|vcap\\.me)' +
  '|kubernetes\\.default(?:\\.svc)?|host\\.docker\\.internal|gateway\\.docker\\.internal)';

// A URL may carry no scheme at all ("//127.0.0.1/"): the browser or client reuses the current one.
const URL_SCHEME = '(?:(?:https?|ftp|wss?|gopher|dict|ldaps?|tftp|sftp|rediss?|mongodb|mysql|postgres(?:ql)?|amqp|memcached?|smb|jar:https?):)?\\/\\/';
const CREDENTIALS = '(?:[^\\/\\s@]{0,80}@)?';
// Ports of databases, caches, brokers and control planes. A web client has no business on any of
// them, so an internal address on one is a pivot attempt rather than somebody's development server
// (3000, 5173, 8000, 8080 and friends are deliberately absent).
const SERVICE_PORT = ':(?:50070|27017|27018|27019|15672|11211|10250|9300|9200|9160|9092|9042|8529|8500|8086|7199|7077|7001|6443|6380|6379|5984|5900|5672|5601|5432|4440|4369|3389|3306|3268|2380|2379|2376|2375|2181|2049|1883|1521|1433|995|993|873|636|587|465|445|389|161|143|139|135|111|110|53|25|23|22)\\b';
// Hosts and marker strings that bring a value into range of the SSRF rules.
const INTERNAL_LITS = ['localhost', '127.', '0.0.0.0', '//0', '0x7f', '0177', '2130706433', '[', '10.', '192.168.', '172.', '169.254.', '100.',
  '.internal', '.local', '.lan', '.intranet', '.corp', '.arpa', 'nip.io', 'sslip.io', 'xip.io', 'lvh.me', 'localtest.me', 'vcap.me', 'kubernetes', 'docker'];

// A host may be written the way inet_aton reads it: one number, or two to four parts, each decimal,
// hexadecimal or octal, the last one absorbing the bytes the missing parts would have held. No regex
// can tell which range such a number lands in, so the rule below decodes it and lets lib/ip.js
// classify the result rather than restating the private ranges in a second, worse form.
const DEC = /^\d{1,10}$/;
const HEX = /^0x[0-9a-f]{1,8}$/;
const OCT = /^0[0-7]{1,11}$/;
const NOT_PUBLIC = new Set(['private', 'loopback', 'linklocal', 'cgnat', 'metadata', 'unspecified']);

/** @returns {string} dotted quad, or '' when `host` is not an inet_aton address */
function inetAton(host) {
  const parts = host.split('.');
  if (parts.length > 4) return '';
  let n = 0;
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    const v = HEX.test(p) ? parseInt(p.slice(2), 16) : OCT.test(p) ? parseInt(p.slice(1), 8) : DEC.test(p) ? Number(p) : -1;
    if (v < 0) return '';
    const last = i === parts.length - 1;
    const width = last ? Math.pow(256, 4 - i) : 256;
    if (v >= width) return '';
    n = n * width + v;
  }
  return (n >>> 24) + '.' + ((n >>> 16) & 255) + '.' + ((n >>> 8) & 255) + '.' + (n & 255);
}

/** Does this host text, read the way a URL parser reads it, name an address inside the network? */
function numericInternal(m) {
  const host = m[1];
  // An ordinary dotted quad is ssrf.internal-url's business. 0.0.0.0 is not: it is a bind address,
  // never a destination anybody means to name, and reaches the loopback interface on Linux.
  const v4 = parseV4(host);
  if (v4 > 0) return false;
  const dotted = inetAton(host);
  if (dotted === '') return false;
  const p = parseIp(dotted);
  return p !== null && NOT_PUBLIC.has(classify(p));
}
const NUMERIC_PART = '(?:0x[0-9a-f]{1,8}|0[0-7]{1,11}|\\d{1,10})';

module.exports = [
  // ---- SSRF ---------------------------------------------------------------------------------------
  { id: 'ssrf.cloud-metadata', s: 5, l: 1,
    lits: ['169.254', '100.100.100.200', '192.0.0.192', 'fd00:ec2', '2852039166', '0xa9fe', '0251.0376', '0xa9.0xfe', 'a9fe:a9fe', 'metadata', 'instance-data', '/opc/v', '02517752'],
    d: 'cloud metadata service',
    re: /(?:^|[\/@=\s"'(,;])(?:169\.254\.169\.254|169\.254\.170\.2|169\.254\.43518|100\.100\.100\.200|192\.0\.0\.192|\[?fd00:ec2::254\]?|2852039166|0xa9fea9fe|0xa9fe\.0xa9fe|025177524776|0251\.0376\.0251\.0376|0251\.0376\.43518|0xa9\.0xfe\.0xa9\.0xfe|\[::ffff:169\.254\.169\.254\]|\[::ffff:a9fe:a9fe\]|metadata\.google\.internal|metadata\.goog|metadata\.azure\.com|metadata\.tencentyun\.com|metadata\.platformequinix\.com|metadata\.packet\.net|metadata\.oraclecloud\.com|metadata\.scaleway\.com|instance-data(?:\.ec2\.internal)?)\.?(?:$|[:\/?#\s"'),;])|\/latest\/(?:meta-data|user-data|dynamic|api\/token)\b|\/computemetadata\/v1|\/metadata\/(?:instance|identity|v1)\b|\/opc\/v[12]\/instance/ },

  { id: 'ssrf.internal-url', s: 3, l: 1,
    lits: ['//'],
    and: INTERNAL_LITS,
    d: 'URL pointing at a loopback or private address',
    re: new RegExp('(?:^|[\\s"\'=(,;])' + URL_SCHEME + CREDENTIALS + INTERNAL_HOST + '\\.?(?:$|[:\\/?#\\s"\'),;])') },

  // A loopback or private address is normal in a development link; a database, cache or control-plane
  // port behind one is not reachable from a browser at all, so naming it is a pivot, not a mistake.
  { id: 'ssrf.internal-service-port', s: 2, l: 1,
    lits: ['//'],
    and: INTERNAL_LITS,
    d: 'internal address on the port of a database, cache, broker or control plane',
    re: new RegExp('(?:^|[\\s"\'=(,;])' + URL_SCHEME + CREDENTIALS + INTERNAL_HOST + '\\.?' + SERVICE_PORT) },

  { id: 'ssrf.obfuscated-ip', s: 3, l: 1, lits: ['://'],
    d: 'URL whose host is an IP address written as a single number, in hex, in octal, in short form, with mixed octets or as a bracketed IPv6 literal',
    re: /(?:^|[\s"'=(,;])(?:https?|ftp|gopher|dict|wss?|rediss?|mongodb|mysql|postgres(?:ql)?):\/\/(?:[^\/\s@]{0,80}@)?(?:0x[0-9a-f]{1,8}(?:\.(?:0x)?[0-9a-f]{1,8}){0,3}|(?:\d{1,3}\.){1,3}0x[0-9a-f]{1,8}(?:\.(?:0x)?[0-9a-f]{1,8}){0,3}|(?:\d{1,3}\.){1,3}0[0-7]{2,10}(?:\.\d{1,3}){0,3}|\d{8,10}|0\d{1,15}(?:\.\d{1,10}){0,3}|\d{1,3}\.\d{1,8}|\d{1,3}\.\d{1,3}\.\d{1,5}|\[[0-9a-f:]{1,6}:[\w:.%]{0,45}\])(?:$|[:\/?#\s"'),;])/ },

  { id: 'ssrf.numeric-internal', s: 2, l: 1, lits: ['//'],
    d: 'URL host written as a number that decodes to an address inside the network',
    re: new RegExp('(?:^|[\\s"\'=(,;])' + URL_SCHEME + CREDENTIALS + '(' + NUMERIC_PART + '(?:\\.' + NUMERIC_PART + '){0,3})(?:$|[:\\/?#\\s"\'),;])'),
    post: numericInternal },

  { id: 'ssrf.wildcard-dns', s: 3, l: 1, lits: ['nip.io', 'sslip.io', 'xip.io', 'lvh.me', 'localtest.me', 'vcap.me'],
    d: 'wildcard DNS name that resolves to an address chosen by whoever wrote it',
    re: /(?:\d{1,3}[.-]){3}\d{1,3}\.(?:nip\.io|sslip\.io|xip\.io)\b|(?:^|[\/.@\s"'=])(?:lvh\.me|localtest\.me|vcap\.me)\b/ },

  { id: 'ssrf.oast-domain', s: 5, l: 1,
    lits: ['burpcollaborator', 'oastify', 'oast.', 'interact.sh', 'interactsh', 'dnslog.cn', 'ceye.io', 'canarytokens'],
    d: 'out-of-band attack-tool callback domain',
    re: /\b(?:burpcollaborator\.net|oastify\.com|oast\.(?:fun|pro|live|site|online|me)|interact\.sh|interactsh\.com|dnslog\.cn|ceye\.io)\b/ },

  { id: 'ssrf.exotic-scheme', s: 5, l: 1, lits: ['gopher:', 'dict:'],
    d: 'gopher or dict URL',
    re: /(?:^|[\s"'=(,;])(?:gopher|dict):\/\// },

  { id: 'ssrf.scheme', s: 3, l: 1,
    lits: ['ldap:', 'ldaps:', 'rmi:', 'iiop:', 'tftp:', 'sftp:', 'smb:', 'redis:', 'rediss:', 'mongodb:', 'mongodb+srv:', 'mysql:', 'postgres:', 'postgresql:', 'amqp:', 'amqps:', 'memcache:', 'memcached:', 'zookeeper:', 'jdbc:'],
    d: 'URL scheme a web client never follows: a directory, a wire protocol or a datastore driver',
    re: /(?:^|[\s"'=(,;])(?:(?:ldaps?|rmi|iiop|tftp|sftp|smb|rediss?|mongodb(?:\+srv)?|mysql|postgres(?:ql)?|amqps?|memcached?|zookeeper):\/\/|jdbc:[a-z0-9]{1,12}:)/ },

  // The last two branches are what a URL parser disagrees about: anything before an "@" is credentials,
  // not the host, and "\u3002" is folded to "." while reading the host but not by anything else. The
  // ideographic full stop rules out an "and" group, whose literals have to be ASCII.
  { id: 'ssrf.url-confusion', s: 4, l: 1, lits: ['http'],
    d: 'URL crafted to confuse host parsing',
    re: new RegExp('https?:\\/\\/[^\\/\\s?#]{0,100}\\\\[^\\/\\s?#]{0,100}@|https?:\\/\\/[^\\/\\s?#@]{0,100}@[^\\/\\s?#@]{0,100}@|https?:\\/\\/[^\\/\\s?#@]{1,100}#[^\\/\\s?#]{0,100}@|https?:\\\\\\\\|https?:\\/\\\\' +
      '|https?:\\/\\/[^\\/\\s?#]{1,100}@' + INTERNAL_HOST + '\\.?(?:$|[:\\/?#\\s"\'),;])' +
      // a root-anchored host ("127.0.0.1./"), with the dot before a delimiter so that a URL at the
      // end of a sentence is not read as one
      '|https?:\\/\\/(?:[^\\/\\s?#@]{0,80}@)?' + INTERNAL_HOST + '\\.[:\\/?#]' +
      '|https?:\\/\\/(?:[^\\/\\s?#@]{0,80}@)?(?:\\d{1,3}|localhost|0x[0-9a-f]{1,8})\\u3002') },

  // ---- LDAP ---------------------------------------------------------------------------------------------
  { id: 'ldap.filter', s: 5, l: 1, lits: ['(|', '(&', ')(', '*)', '(!'],
    d: 'LDAP filter injection',
    re: /\)\s?\(\s?[|&!]\s?\(|\(\s?[|&]\s?\(\s?[\w-]{1,30}\s?[=~<>]|\*\s?\)\s?\(\s?[\w-]{1,30}\s?=|\)\s?\(\s?(?:uid|cn|sn|mail|objectclass|samaccountname|userpassword|givenname|memberof|ou|dc|member)\s?=\s?\*|\(\s?(?:uid|cn|objectclass|samaccountname|userpassword)\s?=\s?\*\s?\)|^\*\s?\)\s?\(|\)\s?\(\s?[&|]\s?\)/ },

  // ---- XPath --------------------------------------------------------------------------------------------
  { id: 'xpath.injection', s: 4, l: 1,
    lits: ['::', 'count(', 'string-length', 'name(', 'doc(', 'unparsed-text', '//*', '] |', ']|'],
    d: 'XPath injection',
    re: /(?:^|[\s"'=(\[\/|])(?:ancestor|ancestor-or-self|attribute|child|descendant|descendant-or-self|following|following-sibling|namespace|preceding|preceding-sibling)::[\w*]|['"]\s?\]\s?\|\s?\/\/|['"]\s?(?:or|and)\s(?:count|string-length|substring|contains|starts-with|name|local-name|position|last|normalize-space|string|number|boolean|not)\s?\(|\b(?:count|string-length|name|local-name)\s?\(\s?\/{1,2}[\w*]|\bdoc\s?\(\s?['"](?:https?|file):|\bunparsed-text\s?\(|\/\/\*\s?\[/ },

  // ---- prototype pollution ----------------------------------------------------------------------------------
  { id: 'proto.key', s: 5, l: 1, w: LOC.NAME, lits: ['__proto__'],
    d: '__proto__ supplied as a key',
    re: /(?:^|[\[.\]])__proto__(?:$|[\[.\]])/ },

  { id: 'proto.constructor-prototype', s: 5, l: 1, lits: ['prototype'],
    d: 'constructor.prototype path',
    re: /\bconstructor\s?(?:\]\s?\[|\.|\[)\s?["']?prototype\b|"constructor"\s?:\s?\{\s?"prototype"/ },

  { id: 'proto.path-value', s: 4, l: 1, w: LOC.ALL & ~LOC.NAME, lits: ['__proto__'],
    d: '__proto__ inside a property path or serialised object',
    re: /(?:^|[.\[\]"'{,\s&?=])__proto__(?:$|[.\[\]"':\s=%])/ },

  { id: 'proto.view-engine-key', s: 5, l: 1, w: LOC.NAME,
    lits: ['outputfunctionname', 'escapefunction', 'localsname', 'destructuredlocals'],
    d: 'template-engine option supplied as a key',
    re: /^(?:outputfunctionname|escapefunction|localsname|destructuredlocals)$/ },

  { id: 'proto.view-engine-gadget', s: 5, l: 1,
    lits: ['outputfunctionname', 'escapefunction', 'view options'],
    d: 'template-engine option used as a code-execution gadget',
    re: /settings\s?\]?\s?\[\s?['"]?view options|\b(?:outputfunctionname|escapefunction)\s?["']?\s?[\]:=]/ },

  // ---- weak evidence, paranoid only (level 3) ----------------------------------------------------------------
  { id: 'ssrf.internal-host-exotic', s: 3, l: 3, lits: ['://'],
    d: 'loopback address written in a notation that ordinary URLs never use',
    re: /:\/\/(?:[^\/\s@]{0,80}@)?(?:\[0{1,4}(?::0{1,4}){1,6}(?::ffff)?:(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0{0,3}1)\]|0[0-7]{8,16}(?:$|[:\/?#])|(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\.(?:$|[:\/?#]))/ },

  { id: 'ssrf.credentials-internal', s: 3, l: 3, lits: ['@'], and: ['://'],
    d: 'URL with credentials in front of a loopback or private host',
    re: /:\/\/[^\/\s@]{1,80}@(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|0x[0-9a-f]{1,8}|\d{8,10}|0\d{1,12}|\[[0-9a-f:.]{2,45}\]|[\w.-]{1,60}\.(?:internal|local|localhost|lan|intranet|corp))(?:$|[:\/?#\s"'),;])/ },

  { id: 'ldap.filter-nested', s: 3, l: 3, lits: ['*)', ')(', '(|', '(&'],
    d: 'LDAP filter fragment that closes a group and opens another',
    re: /\*\s?\)\s?\(|\)\s?\(\s?\(\s?[|&!]|\(\s?[|&]\s?\(\s?[\w-]{1,30}\s?=\s?[\w*]/ },

  { id: 'proto.prototype-path', s: 3, l: 3, lits: ['prototype'],
    d: 'assignment into an object prototype',
    re: /\bprototype\s?(?:\.\s?|\[\s?["']?)[\w$]{1,40}["']?\s?\]?\s?[:=]/ }
];
