'use strict';

// Which request-forgery targets the pattern layer can recognise from the text of a value alone,
// and which it deliberately does not.
//
// A firewall sits in the request path, so it may not resolve a name: a DNS lookup would put a
// network round trip, a cache-poisoning surface and a rebinding race into every request. That rules
// out whole shapes from this layer, however obviously hostile they are once resolved:
//
//   * a name the attacker controls that resolves to 127.0.0.1 or 169.254.169.254 (DNS rebinding);
//   * a link shortener, a redirector or an OAuth callback that lands on an internal address;
//   * a host whose A record changes between the check and the connection (TOCTOU).
//
// Those belong to the runtime guard in lib/rasp/: wall.checkUrl and wall.protectOutbound look at the
// address the request is actually about to be made to, after resolution and after every redirect
// hop, which is the only place the question can be answered. The last test here pins that division:
// the loopback and private URLs this layer lets through on purpose are refused there.

const test = require('node:test');
const assert = require('node:assert/strict');
const { Engine } = require('../lib/engine');
const { LOC } = require('../lib/loc');
const outbound = require('../lib/rasp/outbound');

// The default sensitivity: rule level 2, a request refused at a score of 4.
const strict = new Engine({ level: 2 });
const score = (value, loc) => strict.scan(value, loc, false, null, null);

// Shapes a request filter can decide from the characters in front of it, grouped by what makes
// them decidable. Every one of them is refused wherever a value may carry a URL.
const REFUSED = {
  'IPv6 literals for the loopback, unspecified and private ranges': [
    'http://[::1]/',
    'http://[::1]:8080/admin',
    'http://[0:0:0:0:0:0:0:1]/',
    'http://[0000:0000:0000:0000:0000:0000:0000:0001]/',
    'http://[::]:8080/',
    'http://[fd00::1]/',
    'http://[fe80::1%25eth0]/'
  ],
  'IPv4-mapped and tunnelled IPv6 forms': [
    'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:7f00:1]/',
    'http://[0:0:0:0:0:ffff:127.0.0.1]/',
    'http://[64:ff9b::7f00:1]/',
    'http://[2002:7f00:1::]/'
  ],
  'an address written as one number, in hex or in octal': [
    'http://2130706433/',
    'http://0x7f000001/',
    'http://017700000001/',
    'http://127.1/',
    'http://127.0.1/',
    'http://0/',
    'http://0.0.0.0:8080/',
    // decimal and hexadecimal forms of private addresses, decoded and then classified by lib/ip.js
    'http://3232235777/',
    'http://167772161/',
    'http://0xc0a80001/'
  ],
  'octets mixed between notations': [
    'http://0177.0.0.1/',
    'http://0x7f.0.0.1/',
    'http://192.168.0x1.1/'
  ],
  'credentials in front of an internal host': [
    'http://user@127.0.0.1/',
    'http://user:pass@localhost:8080/admin',
    'https://example.com@127.0.0.1/',
    'http://evil.example@192.168.0.1/'
  ],
  'a URL written so that two parsers disagree about the host': [
    'http://evil.example#@127.0.0.1/',
    'http://evil.example\\@127.0.0.1/',
    'http://evil.example@@127.0.0.1/',
    'http:/\\127.0.0.1/',
    'http://127.0.0.1./',
    'http://localhost.:8080/',
    // U+3002 is folded to "." while a host is read, and by nothing else
    'http://127\u30020\u30020\u30021/',
    'http://localhost\u3002evil.example/'
  ],
  'a chain that names an internal host further along': [
    'https://example.com/redirect?url=http://169.254.169.254/latest/meta-data/',
    'https://example.com/r?next=//169.254.169.254/',
    'https://evil.example/?redirect_uri=http://127.0.0.1:2375/containers/json',
    '//127.0.0.1:6379/'
  ],
  'cloud metadata services and their alternate spellings': [
    'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://metadata.google.internal./',
    'http://[::ffff:169.254.169.254]/latest/meta-data/',
    'http://[fd00:ec2::254]/latest/meta-data/',
    'http://100.100.100.200/latest/meta-data/',
    'http://0xa9fe.0xa9fe/',
    'http://169.254.169.254.nip.io/'
  ],
  'a scheme no browser follows, pointed inside': [
    'gopher://127.0.0.1:11211/_stats',
    'dict://127.0.0.1:11211/',
    'ldap://127.0.0.1:389/',
    'sftp://127.0.0.1/',
    'redis://127.0.0.1:6379/0'
  ],
  'an internal address on a port no web client speaks to': [
    'http://127.0.0.1:6379/',
    'http://localhost:11211/',
    'http://127.0.0.1:2375/containers/json',
    'http://127.0.0.1:9200/_cat/indices',
    'http://10.0.0.1:27017/',
    'http://192.168.1.1:22/',
    'http://localhost:5432/'
  ]
};

for (const [group, payloads] of Object.entries(REFUSED)) {
  test('refused at the default sensitivity: ' + group, () => {
    const missed = [];
    for (const value of payloads) {
      for (const loc of [LOC.QUERY, LOC.BODY]) {
        const s = score(value, loc);
        if (s < 4) missed.push(JSON.stringify(value) + ' scored ' + s);
      }
    }
    assert.deepEqual(missed, []);
  });
}

// What people submit: a webhook target, an avatar, a feed, a link with a port, a link with a long
// path. None of them may lose a request, whatever else the rule set thinks of them.
const LEGITIMATE = [
  'https://hooks.example.com/abc',
  'https://cdn.example.net/a.png?w=100',
  'https://example.com:8443/feed.xml',
  'https://api.example.com:8443/v2/search?q=widgets&page=3&sort=created_at',
  'https://docs.example.org/guides/2026/deployment/kubernetes/ingress/tls-termination/troubleshooting.html#step-4',
  'https://sub.example.co.uk:8443/a/b/c.html#section-2',
  'https://user:pass@example.com/',
  'http://[2606:4700:4700::1111]/',
  'https://example.com/path?a=1&b=2',
  'ftp://ftp.example.com/pub/file.zip'
];

test('submitted URLs that are nobody\'s business but the user\'s are not refused', () => {
  const wrong = [];
  for (const value of LEGITIMATE) {
    for (const loc of [LOC.QUERY, LOC.BODY, LOC.HEADER]) {
      const s = score(value, loc);
      if (s >= 4) wrong.push(JSON.stringify(value) + ' scored ' + s);
    }
  }
  assert.deepEqual(wrong, []);
});

// A development server on a loopback or private address is something people write about and link
// to, so the pattern layer notes it and leaves it alone. The guard for the outbound call does not.
const DEVELOPMENT = [
  'http://localhost:3000/callback',
  'http://127.0.0.1:8080/',
  'http://192.168.1.10/admin',
  'http://localhost:5173/',
  'Works on http://localhost:8080 but not in production.'
];

test('a plain development URL is weak evidence, not grounds to refuse', () => {
  const wrong = [];
  for (const value of DEVELOPMENT) {
    for (const loc of [LOC.QUERY, LOC.BODY]) {
      const s = score(value, loc);
      if (s >= 4) wrong.push(JSON.stringify(value) + ' scored ' + s);
    }
  }
  assert.deepEqual(wrong, []);
});

test('what this layer lets through on purpose is refused where the request is made', () => {
  for (const value of ['http://localhost:3000/callback', 'http://127.0.0.1:8080/', 'http://192.168.1.10/admin', 'http://10.0.0.5:8080/dashboard']) {
    assert.equal(outbound.checkUrl(value).reason, 'ssrf.private-address', value);
  }
  for (const value of LEGITIMATE.slice(0, 5)) assert.equal(outbound.checkUrl(value).ok, true, value);
});
