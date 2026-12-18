'use strict';

// The helpers the application calls itself, where the firewall can no longer see the value:
// escaping for a sink, merging without prototype pollution, and starting a program without a shell.

const test = require('node:test');
const assert = require('node:assert/strict');
const ironwall = require('..');

const safe = ironwall.safe;

test('a shell argument comes back as one argument, whatever is in it', () => {
  assert.equal(safe.shellArg('plain'), "'plain'");
  assert.equal(safe.shellArg("it's"), "'it'\\''s'");
  assert.equal(safe.shellArg('$(id)'), "'$(id)'", 'command substitution is inside the quotes, so the shell never runs it');
  assert.equal(safe.shellArg('a; rm -rf /'), "'a; rm -rf /'");
  assert.equal(safe.shellArg(''), "''");
  assert.throws(() => safe.shellArg('a\0b'), /null/i, 'a null byte would truncate the argument');
});

test('a Windows argument survives cmd.exe before the program reads it', () => {
  // cmd.exe reads the line first and knows no backslash escape: it only counts quotes. The
  // quotes therefore reach it as "^"", so it never considers itself inside a quoted run, and
  // every character it treats as syntax is behind a caret. What the program finally parses is
  // the text between the carets.
  const uncaret = (s) => s.replace(/\^(.)/g, '$1');
  // CommandLineToArgvW: 2n backslashes then a quote is n backslashes and a delimiter;
  // 2n+1 is n backslashes and a literal quote.
  const argv = (line) => {
    let out = '';
    let slashes = 0;
    let quoted = false;
    for (const c of line) {
      if (c === '\\') { slashes++; continue; }
      if (c === '"') { out += '\\'.repeat(slashes >> 1); if (slashes % 2 === 1) out += '"'; else quoted = !quoted; slashes = 0; continue; }
      out += '\\'.repeat(slashes) + c; slashes = 0;
    }
    return out + '\\'.repeat(slashes >> 1);
  };
  for (const value of ['a b', 'plain', '', 'x"&calc.exe', 'a\\', 'a\\\\"b', 'a|b', 'a>b', 'a&&b', 'a^b', '(a)', '"']) {
    const quoted = safe.shellArg(value, 'win32');
    const line = uncaret(quoted);
    assert.equal(argv(line), value, JSON.stringify(value) + ' came back changed');
    // Nothing cmd.exe acts on is left bare: every one of its metacharacters is behind a caret.
    assert.ok(!/(^|[^^])[&|<>()"]/.test(quoted), JSON.stringify(value) + ' leaves cmd syntax exposed: ' + quoted);
  }
  assert.throws(() => safe.shellArg('a%PATH%b', 'win32'), /%/, 'cmd expands %VAR% inside quotes and "^" does not stop it');
  assert.throws(() => safe.shellArg('a!b!', 'win32'), /!/, 'delayed expansion has the same problem');
});

test('a path segment can never become a path', () => {
  assert.equal(safe.pathSegment('report.pdf'), 'report.pdf');
  assert.equal(safe.pathSegment('a..b'), 'a..b', 'dots inside a name are ordinary');
  for (const [value, expected] of [['../etc/passwd', '.._etc_passwd'], ['a/b', 'a_b'], ['a\\b', 'a_b'], ['..', '_'], ['.', '_'], ['', '_']]) {
    const out = safe.pathSegment(value);
    assert.equal(out, expected, JSON.stringify(value));
    assert.ok(out.indexOf('/') === -1 && out.indexOf('\\') === -1 && out !== '.' && out !== '..', 'no separator survives');
  }
  assert.equal(safe.pathSegment('a\0b'), 'a_b', 'control characters are replaced');
  assert.equal(safe.pathSegment('report.pdf.'), 'report.pdf', 'Windows drops trailing dots, so they are dropped here');
  assert.match(safe.pathSegment('CON'), /^_CON$/, 'a device name is no longer one');
  assert.equal(safe.pathSegment('x'.repeat(400)).length, 255);
});

test('an identifier is checked against what an identifier may be, never escaped into one', () => {
  assert.equal(safe.sqlIdentifier('created_at'), '"created_at"');
  assert.equal(safe.sqlIdentifier('createdAt', { dialect: 'mysql' }), '`createdAt`');
  for (const bad of ['a"b', 'a;b', 'drop table users', '', 'users.id', 'a'.repeat(200)]) {
    assert.throws(() => safe.sqlIdentifier(bad), /identifier/i, JSON.stringify(bad));
  }
  assert.equal(safe.sqlIdentifier('name', { allow: ['name', 'created_at'] }), '"name"');
  assert.throws(() => safe.sqlIdentifier('secret', { allow: ['name'] }), /allows/, 'a name from a request has to be on the list');
});

test('escaping for a sink leaves nothing the sink can read as syntax', () => {
  assert.equal(safe.htmlAttr('a"b<c>&d'), 'a&quot;b&lt;c&gt;&amp;d');
  assert.equal(safe.htmlAttr("onload=alert('x')"), 'onload&#61;alert(&#39;x&#39;)', 'unquoted attributes are covered too');
  assert.equal(safe.ldapFilter('a)(b'), 'a\\29\\28b');
  assert.equal(safe.ldapFilter('*'), '\\2a');
  assert.equal(safe.xpath('ada'), "'ada'");
  assert.equal(safe.xpath("a'b"), '"a\'b"', 'the other quote is used when it can be');
  assert.equal(safe.xpath('a\'b"c'), 'concat(\'a\', "\'", \'b"c\')', 'and concat when neither can');
  assert.equal(safe.csvCell('=1+1'), "'=1+1", 'a formula is not a value');
  assert.equal(safe.csvCell('plain'), 'plain');
  assert.equal(safe.csvCell('a,b'), '"a,b"');
  assert.match(safe.luceneQuery('a+b'), /a\\\+b/);
  assert.equal(safe.luceneQuery('red AND blue'), 'red and blue', 'operators become terms');
});

test('merging and parsing never reach the prototype', () => {
  const target = {};
  safe.safeMerge(target, JSON.parse('{"__proto__":{"polluted":true},"a":1}'));
  assert.equal(target.a, 1);
  assert.equal({}.polluted, undefined, 'the object prototype is untouched');

  const deep = safe.safeMerge({}, JSON.parse('{"a":{"constructor":{"prototype":{"x":1}}},"b":2}'));
  assert.deepEqual(deep, { a: {}, b: 2 }, 'the dangerous keys are dropped at every depth, the rest is kept');

  assert.throws(() => safe.safeSet({}, '__proto__.x', 1), /cannot be set/);
  assert.deepEqual(safe.safeSet({}, 'a.b.c', 1), { a: { b: { c: 1 } } });

  const parsed = safe.safeJson('{"__proto__":{"isAdmin":true},"name":"ada"}');
  assert.deepEqual(Object.keys(parsed), ['name']);
  assert.equal({}.isAdmin, undefined);
  assert.throws(() => safe.safeJson('{'), /json/i);
  assert.equal(safe.isUnsafeKey('constructor'), true);
  assert.equal(safe.isUnsafeKey('name'), false);
});

test('a program is started without a shell', async () => {
  const out = await safe.run('echo', ['hello', 'world']);
  assert.equal(String(out.stdout).trim(), 'hello world');

  // Metacharacters are plain text to the program, because there is no shell to read them.
  const literal = await safe.run('echo', ['a;b|c$(id)']);
  assert.equal(String(literal.stdout).trim(), 'a;b|c$(id)');

  await assert.rejects(() => safe.run('echo hello', []), /program/i, 'the program is a program, not a command line');
  await assert.rejects(() => safe.run('echo', [{}]), /argument/i, 'an argument is a string, a number or a boolean');
  assert.equal(String(safe.runSync('echo', ['ok']).stdout).trim(), 'ok');
  assert.equal(safe.runSync('echo', ['ok']).status, 0);
});
