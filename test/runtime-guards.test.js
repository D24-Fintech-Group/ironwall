'use strict';

// Shell, file-system and outbound-request guards, end to end. The pattern rules for these attack
// classes are switched off so that only the runtime guards stand between the request and the sink.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const util = require('node:util');
const ironwall = require('..');
const { listen, close, request } = require('./helpers/http');
const shell = require('../lib/rasp/shell');
const fsGuard = require('../lib/rasp/path');
const outbound = require('../lib/rasp/outbound');
const { inputsOf } = require('../lib/rasp/inputs');

const idx = (values) => inputsOf({ path: '/t', pathDecoded: '/t', inputs: values, inputIndex: null });
const enc = encodeURIComponent;
const OFF = { rules: { disable: ['ssrf', 'cmdi', 'lfi', 'trav', 'code'] }, scanner: false, rateLimit: false, probeLimit: false };

async function serve(options, handler) {
  const events = [];
  const { outbound: outboundOptions, shell: shellOptions, fs: fsOptions, ...wallOptions } = options || {};
  const wall = ironwall(Object.assign({ log: (e) => events.push(e) }, OFF, wallOptions));
  wall.protectShell(shellOptions);
  wall.protectFs(fsOptions);
  wall.protectOutbound(outboundOptions);
  const server = http.createServer((req, res) => {
    Promise.resolve().then(() => handler(req, res, new URL(req.url, 'http://x'))).then((out) => { if (!res.writableEnded) res.end(String(out)); }, (e) => { res.statusCode = 500; res.end('application error: ' + e.message); });
  });
  wall.attach(server);
  const port = await listen(server);
  return { wall, port, events, reasons: () => events.filter((e) => e.action === 'block' || e.action === 'monitor').map((e) => e.reason), async stop() { await close(server); wall.close(); } };
}

test('the runtime guards come with the firewall: nothing to install by hand', async () => {
  // Not one protect* call here. Creating the firewall wraps the shell, the file system and
  // outbound requests, because a request value reaching one of those is the same attack
  // whether or not the team remembered the extra line.
  const events = [];
  const wall = ironwall(Object.assign({ log: (e) => events.push(e) }, OFF));
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'ironwall-auto-'));
  fs.writeFileSync(path.join(base, 'note.txt'), 'mine');
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    try {
      if (url.pathname === '/read') res.end(fs.readFileSync(path.join(base, url.searchParams.get('name')), 'utf8'));
      else if (url.pathname === '/run') res.end(String(cp.execSync('echo ' + url.searchParams.get('msg'))));
      else if (url.pathname === '/fetch') {
        http.get('http://' + url.searchParams.get('host') + '/', (r) => { r.resume(); res.end('fetched'); }).on('error', (e) => { res.statusCode = 502; res.end(e.message); });
      } else res.end('ok');
    } catch (e) { if (!res.writableEnded) { res.statusCode = 500; res.end('application error'); } }
  });
  wall.attach(server);
  const port = await listen(server);
  try {
    assert.equal((await request(port, { path: '/read?name=note.txt' })).status, 200, 'an ordinary file name still works');
    assert.equal((await request(port, { path: '/read?name=' + enc('../../etc/passwd') })).status, 403, 'a path that leaves the folder');
    assert.equal((await request(port, { path: '/run?msg=hello' })).status, 200);
    assert.equal((await request(port, { path: '/run?msg=' + enc('hi; id') })).status, 403, 'a value that changes the command');
    assert.equal((await request(port, { path: '/fetch?host=' + enc('169.254.169.254') })).status, 403, 'a destination the request named, inside the network');
    assert.deepEqual([...new Set(events.filter((e) => e.action === 'block').map((e) => e.reason))].sort(), ['cmdi.command', 'path.traversal', 'ssrf.private-address']);
    assert.equal(wall.guard.raspActive, true);
  } finally { await close(server); wall.close(); fs.rmSync(base, { recursive: true, force: true }); }
});

test('a password that reaches a shell is refused without being written to the log', async () => {
  // The guards compare every request value against the sink, credential fields included: a
  // password in a command line is the incident worth catching. What they report is the text
  // that matched, which here is the password itself, and the package promises one is never
  // logged (lib/real/fields.js, README).
  const events = [];
  const wall = ironwall(Object.assign({ log: (e) => events.push(e) }, OFF));
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      let data = {};
      try { data = JSON.parse(body || '{}'); } catch (_) { /* not json */ }
      try { res.end(String(cp.execSync('echo ' + data.password))); } catch (e) { if (!res.writableEnded) { res.statusCode = 500; res.end('application error'); } }
    });
  });
  wall.attach(server);
  const port = await listen(server);
  try {
    const secret = 'hunter2-correct-horse; id';
    const r = await request(port, { path: '/signin', body: JSON.stringify({ username: 'alice', password: secret }), headers: { 'content-type': 'application/json' } });
    assert.equal(r.status, 403, 'the command the password changed is refused');
    const blocked = events.filter((e) => e.action === 'block');
    assert.deepEqual(blocked.map((e) => e.reason), ['cmdi.command']);
    assert.equal(JSON.stringify(events).includes('hunter2'), false, 'and nothing logged carries the password: ' + JSON.stringify(blocked.map((e) => e.detail)));
    assert.match(blocked[0].detail, /\[redacted\]/, 'the detail still says what happened');
  } finally { await close(server); wall.close(); }
});

test('a host list does not make Origin and Referer the server\'s own word', async () => {
  // With `domains` (or `allowedHosts`) set, the Host header is checked against a list, so a
  // destination that merely repeats it is not a destination the request chose. Origin and
  // Referer are checked against no list at all: a stranger names what they like in them, and an
  // application that follows one is making a request the client asked for.
  const events = [];
  const wall = ironwall(Object.assign({ log: (e) => events.push(e), domains: 'shop.example' }, OFF));
  const server = http.createServer((req, res) => {
    const host = new URL(String(req.headers.referer)).host;
    try {
      http.get('http://' + host + '/', (r) => { r.resume(); res.end('fetched'); }).on('error', () => { res.statusCode = 502; res.end('upstream'); });
    } catch (e) { if (!res.writableEnded) { res.statusCode = 500; res.end('application error'); } }
  });
  wall.attach(server);
  const port = await listen(server);
  // A visitor on the public internet, as seen through the proxy this server sits behind.
  const visitor = { 'x-forwarded-for': '93.184.216.34', host: 'shop.example' };
  try {
    const r = await request(port, { path: '/follow', headers: Object.assign({ referer: 'http://127.0.0.1:1/x' }, visitor) });
    assert.equal(r.status, 403, 'the destination the Referer named is inside the network');
    assert.deepEqual(wall.guard.cfg.domains, ['shop.example']);
    assert.ok(events.some((e) => e.reason === 'ssrf.private-address'), 'reported: ' + events.map((e) => e.reason).join(', '));
  } finally { await close(server); wall.close(); }
});

test('runtime: false leaves the sinks alone, and a named guard keeps its settings', async () => {
  const events = [];
  const wall = ironwall(Object.assign({ log: (e) => events.push(e), runtime: false }, OFF));
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    try { res.end(String(cp.execSync('echo ' + url.searchParams.get('msg')))); } catch (e) { res.statusCode = 500; res.end('application error'); }
  });
  wall.attach(server);
  const port = await listen(server);
  try {
    // The wrappers are global and another test in this file installed them, so what is proved
    // here is that this firewall never switched its own context on: with none, they do nothing.
    assert.equal(wall.guard.raspActive, false);
    assert.equal((await request(port, { path: '/run?msg=' + enc('hi; id') })).status, 200);
    assert.equal(events.filter((e) => e.action === 'block').length, 0);
  } finally { await close(server); wall.close(); }
});

test('shell analysis: quoting decides whether a request value is text or syntax', () => {
  const hit = (cmd, values) => shell.findCommandInjection(cmd, idx(values)) !== null;
  assert.equal(hit('ping -c 1 example.com', ['example.com']), false);
  assert.equal(hit('ping -c 1 example.com; cat /etc/passwd', ['example.com; cat /etc/passwd']), true);
  assert.equal(hit('ping -c 1 example.com && id', ['example.com && id']), true);
  assert.equal(hit('ping -c 1 `id`', ['`id`']), true);
  assert.equal(hit('ping -c 1 $(id)', ['$(id)']), true);
  assert.equal(hit('cat file.txt > /tmp/out', ['file.txt > /tmp/out']), true);
  assert.equal(hit("convert 'my holiday; photo.png' out.jpg", ['my holiday; photo.png']), false, 'inside single quotes everything is text');
  assert.equal(hit("convert 'a.png'; id; echo '' out.jpg", ["a.png'; id; echo '"]), true, 'unless the value closes the quote');
  assert.equal(hit('echo "hello; world"', ['hello; world']), false, 'a semicolon inside double quotes is text');
  assert.equal(hit('echo "hello $(id)"', ['hello $(id)']), true, 'substitution works inside double quotes');
  assert.equal(hit('echo "hello `id`"', ['hello `id`']), true);
  assert.equal(hit('echo "a\\" ; id ; echo \\""', ['a" ; id ; echo "']), false, 'the value is not in the command as received once the application escaped it');
  assert.equal(hit('git log --output=/tmp/x', ['--output=/tmp/x']), true, 'a value that poses as an option');
  assert.equal(hit('grep -r -- --pattern .', ['--pattern']), false, 'after "--" everything is an operand');
  assert.equal(hit('ls my-folder', ['my-folder']), false);
  assert.equal(shell.findArgumentInjection(['clone', '--upload-pack=touch /tmp/x', 'repo'], idx(['--upload-pack=touch /tmp/x'])), '--upload-pack=touch /tmp/x');
  assert.equal(shell.findArgumentInjection(['clone', '--', '--upload-pack=x'], idx(['--upload-pack=x'])), null);
  assert.equal(shell.findArgumentInjection(['resize', '-5'], idx(['-5'])), null, 'a negative number is not an option');
});

test('command injection is stopped before the process starts', async () => {
  const exec = util.promisify(cp.exec);
  const app = await serve({}, async (req, res, url) => {
    const host = url.searchParams.get('host');
    if (url.pathname === '/exec') return (await exec('echo checking ' + host)).stdout;
    if (url.pathname === '/exec-callback') return new Promise((resolve, reject) => cp.exec('echo checking ' + host, (e, out) => (e ? reject(e) : resolve(out))));
    if (url.pathname === '/execSync') return cp.execSync('echo checking ' + host).toString();
    if (url.pathname === '/spawn-shell') return cp.spawnSync('echo checking ' + host, { shell: true }).stdout.toString();
    if (url.pathname === '/quoted') return cp.execSync("echo 'checking " + host.replace(/'/g, "'\\''") + "'").toString();
    if (url.pathname === '/spawn-args') return cp.spawnSync('echo', ['checking', host]).stdout.toString();
    if (url.pathname === '/execFile') return cp.execFileSync('echo', ['checking', host]).toString();
    return 'n/a';
  });
  try {
    for (const route of ['/exec', '/exec-callback', '/execSync', '/spawn-shell']) {
      let r = await request(app.port, { path: route + '?host=example.com' });
      assert.equal(r.status, 200, route);
      assert.equal(r.body.trim(), 'checking example.com');
      for (const payload of ['example.com; echo INJECTED', 'example.com | echo INJECTED', '$(echo INJECTED)', '`echo INJECTED`', 'a && echo INJECTED', 'a\necho INJECTED']) {
        r = await request(app.port, { path: route + '?host=' + enc(payload) });
        assert.equal(r.status, 403, route + ' ' + JSON.stringify(payload));
        assert.ok(!r.body.includes('INJECTED'));
      }
    }
    // without a shell, metacharacters are plain text
    let r = await request(app.port, { path: '/spawn-args?host=' + enc('a; echo INJECTED') });
    assert.equal(r.status, 200);
    assert.equal(r.body.trim(), 'checking a; echo INJECTED');
    // properly quoted by the application
    r = await request(app.port, { path: '/quoted?host=' + enc('a; echo SAFE') });
    assert.equal(r.status, 200);
    assert.equal(r.body.trim(), 'checking a; echo SAFE');
    // an option smuggled into an argument list
    r = await request(app.port, { path: '/execFile?host=' + enc('--version') });
    assert.equal(r.status, 403);
    assert.ok(app.reasons().includes('cmdi.argument'));
    // outside a request nothing is checked
    assert.equal(cp.execSync('echo free; echo text').toString().trim(), 'free\ntext');
  } finally { await app.stop(); }
});

test('Windows shells have their own quoting rules', () => {
  const hit = (cmd, values) => shell.findCommandInjection(cmd, idx(values)) !== null;
  assert.equal(shell.shellKind('bash'), 0);
  assert.equal(shell.shellKind('cmd.exe'), 1);
  assert.equal(shell.shellKind('pwsh'), 2);
  assert.equal(shell.exeOf('"c:\\windows\\system32\\cmd.exe" /c dir'), 'cmd.exe', 'quoted path to the interpreter');
  // cmd.exe
  assert.equal(hit('cmd.exe /c echo holiday.png', ['holiday.png']), false);
  assert.equal(hit('cmd.exe /c echo a & calc.exe', ['a & calc.exe']), true);
  assert.equal(hit('cmd.exe /c echo a | calc.exe', ['a | calc.exe']), true);
  assert.equal(hit('cmd.exe /c type a^&b.txt', ['a^&b.txt']), true, 'the caret escapes, so it is syntax');
  assert.equal(hit('cmd.exe /c echo %USERPROFILE%', ['%userprofile%']), true, 'environment expansion');
  assert.equal(hit('cmd.exe /c echo "hello %PATH%"', ['hello %path%']), true, 'which happens inside double quotes as well');
  assert.equal(hit('cmd.exe /c echo "hello; world"', ['hello; world']), false, '";" separates nothing for cmd.exe');
  assert.equal(hit("cmd.exe /c echo 'a & b'", ['a & b']), true, 'single quotes quote nothing for cmd.exe');
  assert.equal(hit('cmd.exe /c echo a\\b\\c', ['a\\b\\c']), false, 'a backslash is just a path separator');
  // PowerShell
  assert.equal(hit('powershell.exe -c echo a; calc.exe', ['a; calc.exe']), true);
  assert.equal(hit('pwsh -c echo $(calc.exe)', ['$(calc.exe)']), true);
  assert.equal(hit('pwsh -c echo "a `id`"', ['a `id`']), true, 'the backtick escapes inside double quotes');
  assert.equal(hit("pwsh -c echo 'a; b'", ['a; b']), false, 'PowerShell does know single-quoted strings');
  assert.equal(hit("pwsh -c echo 'a'; calc.exe; echo '", ["a'; calc.exe; echo '"]), true, 'unless the value closes the quote');
  // the POSIX rules of this host are untouched
  assert.equal(hit('echo "hello; world"', ['hello; world']), false);
  assert.equal(hit('echo hello; world', ['hello; world']), true);
});

test('protectShell() options: programs that are never checked, and monitor mode', async () => {
  const app = await serve({ shell: { allow: ['echo'], mode: 'monitor' } }, async (req, res, url) => {
    const host = url.searchParams.get('host');
    if (url.pathname === '/echo') return cp.execSync('echo checking ' + host).toString();
    return cp.execSync('printf "%s" ' + host).toString();
  });
  try {
    let r = await request(app.port, { path: '/echo?host=' + enc('example.com; echo ALLOWED') });
    assert.equal(r.status, 200, 'an allowed program is not checked at all');
    assert.ok(r.body.includes('ALLOWED'));
    assert.deepEqual(app.reasons(), [], 'and nothing is reported for it');
    r = await request(app.port, { path: '/printf?host=' + enc('a; echo MONITORED') });
    assert.equal(r.status, 200, 'monitor mode lets the command run');
    assert.ok(r.body.includes('MONITORED'));
    assert.deepEqual(app.events.filter((e) => e.action === 'monitor').map((e) => e.reason), ['cmdi.command']);
    assert.equal(app.wall.bans().length, 0, 'a monitored command does not count against the client');
  } finally { await app.stop(); }
});

test('safePath() keeps a file name from a request inside its directory', () => {
  const base = path.join(os.tmpdir(), 'iw-safe');
  assert.equal(ironwall.safePath(base, 'a/b.png'), path.join(base, 'a', 'b.png'));
  assert.equal(ironwall.safePath(base, './c.txt'), path.join(base, 'c.txt'));
  assert.equal(ironwall.safePath(base, 'sub\\d.txt'), path.join(base, 'sub', 'd.txt'), 'either separator');
  for (const bad of ['../x', 'a/../../x', '..\\..\\x', '/etc/passwd', '\\\\server\\share', 'C:\\Windows\\win.ini', 'c:x', '~/x', 'a\0.png', 'file.txt::$DATA', 'CON', 'nul.txt', 'COM1', 'trailing.', 'trailing ', 'a/./../..']) {
    assert.throws(() => ironwall.safePath(base, bad), (e) => e.code === 'IRONWALL_BLOCKED', JSON.stringify(bad));
  }
  assert.throws(() => ironwall.safePath(base, 42), (e) => e.code === 'IRONWALL_BLOCKED');
  assert.throws(() => ironwall.safePath('', 'x'), /base directory/);
});

test('safePath({ realpath }) sees through symbolic links', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iw-link-'));
  try {
    fs.mkdirSync(path.join(dir, 'base'));
    fs.mkdirSync(path.join(dir, 'outside'));
    fs.writeFileSync(path.join(dir, 'outside', 'secret.txt'), 's');
    try { fs.symlinkSync(path.join(dir, 'outside'), path.join(dir, 'base', 'link')); } catch (e) { t.skip('cannot create symbolic links here'); return; }
    assert.equal(ironwall.safePath(path.join(dir, 'base'), 'link/secret.txt'), path.join(dir, 'base', 'link', 'secret.txt'), 'not checked by default');
    assert.throws(() => ironwall.safePath(path.join(dir, 'base'), 'link/secret.txt', { realpath: true }), (e) => e.reason === 'path.symlink-escape');
    assert.equal(ironwall.safePath(path.join(dir, 'base'), 'new/file.txt', { realpath: true }), path.join(dir, 'base', 'new', 'file.txt'));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('path analysis: which request values steer a file path', () => {
  const esc = (target, values) => fsGuard.findPathEscape(target, idx(values)) !== null;
  assert.equal(esc('/etc/passwd', ['../../../etc/passwd']), true);
  assert.equal(esc('/etc/passwd', ['....//....//etc/passwd']), true, 'survives a filter that strips "../" once');
  assert.equal(esc('/etc/passwd', ['..%2f..%2fetc%2fpasswd']), true);
  assert.equal(esc('/etc/passwd', ['/etc/passwd']), true, 'the whole path came from the request');
  assert.equal(esc('/windows/win.ini', ['..\\..\\windows\\win.ini']), true);
  assert.equal(esc('/srv/app/uploads/photo.png', ['photo.png']), false);
  assert.equal(esc('/srv/app/uploads/a/b.png', ['a/b.png']), false);
  assert.equal(esc('/srv/app/uploads/b.png', ['a/../b.png']), false, 'dot-dot that stays inside is not an escape');
  assert.equal(esc('/srv/app/views/dashboard.html', ['/dashboard']), false, 'a request path is not a file path');
  assert.equal(esc('/srv/app/config.json', ['../x']), false, 'an unrelated file');
  // The application nearly always adds something of its own to the name it was given.
  assert.equal(esc('/srv/app/config/secrets.html', ['../../config/secrets']), true, 'an extension appended by the application');
  assert.equal(esc('/srv/app/etc/passwd.json', ['../../../etc/passwd']), true, 'a suffix after the traversal');
  assert.equal(esc('/var/data/etc/passwd', ['/etc/passwd']), true, 'an absolute value joined onto a base folder');
  assert.equal(esc('/etc/passwd.bak', ['/etc/passwd']), true, 'an absolute value with a suffix');
});

test('path traversal is stopped at the file system', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iw-fs-'));
  fs.mkdirSync(path.join(dir, 'public'));
  fs.writeFileSync(path.join(dir, 'public', 'hello.txt'), 'hello');
  fs.writeFileSync(path.join(dir, 'secret.txt'), 'TOP-SECRET');
  const pub = path.join(dir, 'public');
  const app = await serve({}, async (req, res, url) => {
    const name = url.searchParams.get('name');
    if (url.pathname === '/sync') return fs.readFileSync(path.join(pub, name), 'utf8');
    if (url.pathname === '/promise') return fs.promises.readFile(path.join(pub, name), 'utf8');
    if (url.pathname === '/callback') return new Promise((resolve, reject) => fs.readFile(path.join(pub, name), 'utf8', (e, d) => (e ? reject(e) : resolve(d))));
    if (url.pathname === '/stream') return new Promise((resolve, reject) => { let out = ''; const s = fs.createReadStream(path.join(pub, name)); s.on('data', (c) => { out += c; }); s.on('end', () => resolve(out)); s.on('error', reject); });
    if (url.pathname === '/absolute') return fs.readFileSync(name, 'utf8');
    if (url.pathname === '/write') { fs.writeFileSync(path.join(pub, name), 'written'); return 'ok'; }
    if (url.pathname === '/delete') { fs.unlinkSync(path.join(pub, name)); return 'ok'; }
    if (url.pathname === '/strip') return fs.readFileSync(path.join(pub, name.replace(/\.\.\//g, '')), 'utf8');
    return 'n/a';
  });
  try {
    for (const route of ['/sync', '/promise', '/callback', '/stream']) {
      let r = await request(app.port, { path: route + '?name=hello.txt' });
      assert.equal(r.body, 'hello', route);
      r = await request(app.port, { path: route + '?name=' + enc('../secret.txt') });
      assert.equal(r.status, 403, route);
      assert.ok(!r.body.includes('TOP-SECRET'));
    }
    assert.equal((await request(app.port, { path: '/absolute?name=' + enc(path.join(dir, 'secret.txt')) })).status, 403);
    assert.equal((await request(app.port, { path: '/strip?name=' + enc('....//secret.txt') })).status, 403, 'filter-evasion form');
    assert.equal((await request(app.port, { path: '/write?name=' + enc('../planted.txt') })).status, 403);
    assert.equal(fs.existsSync(path.join(dir, 'planted.txt')), false);
    assert.equal((await request(app.port, { path: '/delete?name=' + enc('../secret.txt') })).status, 403);
    assert.equal(fs.readFileSync(path.join(dir, 'secret.txt'), 'utf8'), 'TOP-SECRET', 'outside a request the file system works as usual');
    assert.equal((await request(app.port, { path: '/write?name=note.txt' })).status, 200);
    assert.ok(app.reasons().every((x) => x === 'path.traversal'));

    // options: a directory that is exempt, and monitor mode
    const shared = fs.mkdtempSync(path.join(os.tmpdir(), 'iw-shared-'));
    fs.writeFileSync(path.join(shared, 'open.txt'), 'SHARED');
    const open = await serve({ fs: { allow: [shared] } }, async (req, res, url) => fs.readFileSync(path.join(pub, url.searchParams.get('name')), 'utf8'));
    try {
      let r = await request(open.port, { path: '/?name=' + enc(path.relative(pub, path.join(shared, 'open.txt'))) });
      assert.equal(r.status, 200, 'a path inside an allowed directory is not checked');
      assert.equal(r.body, 'SHARED');
      assert.deepEqual(open.reasons(), []);
      r = await request(open.port, { path: '/?name=' + enc('../secret.txt') });
      assert.equal(r.status, 403, 'everywhere else is still guarded');
    } finally { await open.stop(); fs.rmSync(shared, { recursive: true, force: true }); }

    const watched = await serve({ fs: { mode: 'monitor' } }, async (req, res, url) => fs.readFileSync(path.join(pub, url.searchParams.get('name')), 'utf8'));
    try {
      const r = await request(watched.port, { path: '/?name=' + enc('../secret.txt') });
      assert.equal(r.status, 200, 'monitor mode lets the read happen');
      assert.equal(r.body, 'TOP-SECRET');
      assert.deepEqual(watched.events.filter((e) => e.action === 'monitor').map((e) => e.reason), ['path.traversal']);
      assert.equal(watched.wall.bans().length, 0);
    } finally { await watched.stop(); }
  } finally { await app.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('checkUrl() judges a URL without resolving it', () => {
  const ok = (u, o) => ironwall.checkUrl(u, o).ok;
  assert.equal(ok('https://example.com/hook'), true);
  assert.equal(ok('http://93.184.216.34/'), true);
  for (const bad of ['http://127.0.0.1/', 'http://localhost:8080/', 'http://app.localhost/', 'http://10.0.0.5/', 'http://192.168.1.1/', 'http://172.16.0.9/', 'http://169.254.169.254/latest/meta-data/',
    'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://[fd00:ec2::254]/', 'http://2130706433/', 'http://0x7f000001/', 'http://0177.0.0.1/', 'http://127.1/', 'http://0/', 'http://100.64.1.1/',
    'file:///etc/passwd', 'gopher://127.0.0.1:6379/_INFO', 'ftp://example.com/', 'https://user:pass@example.com/', 'not a url', '']) {
    assert.equal(ok(bad), false, bad);
  }
  assert.equal(ironwall.checkUrl('http://2130706433/').reason, 'ssrf.private-address');
  assert.equal(ironwall.checkUrl('file:///etc/passwd').reason, 'ssrf.scheme');
  assert.equal(ok('http://10.0.0.5/', { allowHosts: ['10.0.0.0/8'] }), true);
  assert.equal(ok('http://internal.corp/', { allowHosts: ['*.corp'] }), true);
  assert.equal(ok('http://127.0.0.1/', { allowPrivate: true }), true);
});

test('which hosts a request names', () => {
  const hosts = (values) => Array.from(outbound.taintedHosts({ path: '/x', inputs: values })).sort();
  assert.deepEqual(hosts(['http://169.254.169.254/latest']), ['169.254.169.254']);
  assert.deepEqual(hosts(['http://2130706433/', 'HTTP://0x7f.1/', 'http://[::1]:8080/x']), ['127.0.0.1', '::1'].sort());
  assert.deepEqual(hosts(['internal.example:8443/path', 'localhost:3000', '10.0.0.7']), ['10.0.0.7', 'internal.example', 'localhost']);
  assert.deepEqual(hosts(['see https://a.example/x and http://b.example:81/y for details']), ['a.example', 'b.example']);
  assert.deepEqual(hosts(['http%3A%2F%2Fc.example%2F']), ['c.example']);
  assert.deepEqual(hosts(['//d.example/path']), ['d.example']);
  assert.deepEqual(hosts(['search', 'hello world', 'api', 'ann@example.com']), [], 'ordinary words do not name a host');
});

test('server-side request forgery through http and fetch', async () => {
  const internal = http.createServer((req, res) => res.end('INTERNAL-DATA'));
  const internalPort = await listen(internal);
  const get = (target, opts) => new Promise((resolve, reject) => { const r = http.get(target, opts || {}, (res) => { let b = ''; res.on('data', (c) => { b += c; }); res.on('end', () => resolve(b)); }); r.on('error', reject); });
  const fakeLookup = (host, o, cb) => (o && o.all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4));
  const app = await serve({}, async (req, res, url) => {
    const target = url.searchParams.get('url');
    if (url.pathname === '/http') return get(target);
    if (url.pathname === '/fetch') return (await fetch(target)).text();
    if (url.pathname === '/own') return get('http://127.0.0.1:' + internalPort + '/health');
    if (url.pathname === '/own-fetch') return (await fetch('http://127.0.0.1:' + internalPort + '/health')).text();
    if (url.pathname === '/resolves-inward') return get({ hostname: url.searchParams.get('host'), port: internalPort, path: '/', lookup: fakeLookup });
    if (url.pathname === '/then-own') { await get(target).catch(() => {}); return get('http://127.0.0.1:' + internalPort + '/health'); }
    return 'n/a';
  });
  try {
    const targets = ['http://127.0.0.1:' + internalPort + '/', 'http://localhost:' + internalPort + '/', 'http://2130706433:' + internalPort + '/', 'http://0x7f.0.0.1:' + internalPort + '/',
      'http://[::ffff:127.0.0.1]:' + internalPort + '/', 'http://127.1:' + internalPort + '/', 'http://169.254.169.254/latest/meta-data/', 'http://[fd00:ec2::254]/latest/'];
    for (const route of ['/http', '/fetch']) {
      for (const t of targets) {
        const r = await request(app.port, { path: route + '?url=' + enc(t) });
        assert.equal(r.status, 403, route + ' ' + t);
        assert.ok(!r.body.includes('INTERNAL-DATA'));
      }
    }
    assert.equal((await request(app.port, { path: '/resolves-inward?host=cdn.attacker.example' })).status, 403, 'a public-looking name that resolves to an internal address');
    // the application's own calls to internal services are not affected
    assert.equal((await request(app.port, { path: '/own' })).body, 'INTERNAL-DATA');
    assert.equal((await request(app.port, { path: '/own-fetch' })).body, 'INTERNAL-DATA');
    assert.equal((await request(app.port, { path: '/own?note=' + enc('see http://example.com/docs') })).body, 'INTERNAL-DATA', 'a URL in the request that is not the one being called');
    // after a call to a destination the request named, later calls in that request are watched too (redirect hops)
    assert.equal((await request(app.port, { path: '/then-own?url=' + enc('http://203.0.113.1:9/') })).status, 403);
    assert.ok(app.reasons().every((x) => x === 'ssrf.private-address'));
    // outside a request nothing is checked
    assert.equal(await get('http://127.0.0.1:' + internalPort + '/'), 'INTERNAL-DATA');
  } finally { await app.stop(); await close(internal); }
});

test('allowed internal hosts and the egress allowlist', async () => {
  const internal = http.createServer((req, res) => res.end('INTERNAL-DATA'));
  const internalPort = await listen(internal);
  const get = (target) => new Promise((resolve, reject) => { const r = http.get(target, (res) => { let b = ''; res.on('data', (c) => { b += c; }); res.on('end', () => resolve(b)); }); r.on('error', reject); });
  try {
    let app = await serve({ outbound: { allowHosts: ['127.0.0.1'] } }, async (req, res, url) => get(url.searchParams.get('url')));
    try {
      assert.equal((await request(app.port, { path: '/?url=' + enc('http://127.0.0.1:' + internalPort + '/') })).body, 'INTERNAL-DATA', 'explicitly allowed');
      assert.equal((await request(app.port, { path: '/?url=' + enc('http://localhost:' + internalPort + '/') })).status, 403, 'only what was listed');
    } finally { await app.stop(); }
    app = await serve({ outbound: { egress: { allow: ['127.0.0.1', 'api.partner.example', '*.amazonaws.com'] } } }, async () => 'n/a');
    try {
      assert.equal(await get('http://127.0.0.1:' + internalPort + '/'), 'INTERNAL-DATA');
      assert.throws(() => http.get('http://collector.evil.example/steal?d=1'), (e) => e.code === 'IRONWALL_BLOCKED' && e.reason === 'egress.host-not-allowed');
      await assert.rejects(fetch('https://collector.evil.example/steal'), (e) => e.reason === 'egress.host-not-allowed');
      assert.ok(app.events.some((e) => e.reason === 'egress.host-not-allowed' && e.action === 'block' && e.detail.includes('collector.evil.example')));
    } finally { await app.stop(); }
    app = await serve({ outbound: { egress: { allow: ['127.0.0.1'], mode: 'monitor' } } }, async () => 'n/a');
    try {
      const req = http.get('http://198.51.100.250:9/x');
      req.on('error', () => {});
      req.destroy();
      assert.ok(app.events.some((e) => e.reason === 'egress.host-not-allowed' && e.action === 'monitor'));
    } finally { await app.stop(); }
  } finally {
    await close(internal);
    // leave the process-wide state permissive for the tests that follow
    const reset = ironwall({ log: false });
    reset.protectOutbound();
    reset.close();
  }
});

test('redirects of a watched fetch are followed by hand and re-checked', async () => {
  const calls = [];
  const fakeFetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    calls.push([url, init && init.method, init && init.redirect]);
    if (url === 'http://93.184.216.34/start') return new Response(null, { status: 302, headers: { location: 'http://93.184.216.34/next' } });
    if (url === 'http://93.184.216.34/next') return new Response(null, { status: 307, headers: { location: 'http://169.254.169.254/latest/meta-data/' } });
    if (url === 'http://93.184.216.34/ok') return new Response(null, { status: 301, headers: { location: '/final' } });
    if (url === 'http://93.184.216.34/final') return new Response('done');
    if (url === 'http://93.184.216.34/post') return new Response(null, { status: 303, headers: { location: '/final' } });
    return new Response('unexpected ' + url, { status: 500 });
  };
  const wall = ironwall({ log: false });
  wall.protectOutbound();
  const guard = wall.guard;
  const state = { owner: guard, mode: 'tainted', allow: outbound.compileAllow([]), egress: null, egressMode: 'block' };
  const ctx = guard._miniContext(null);
  ctx.res = null;
  const watched = (url, init) => outbound._watchedFetch(guard, state, ctx, fakeFetch, url, init, new URL(url));
  try {
    await assert.rejects(watched('http://93.184.216.34/start'), (e) => e.reason === 'ssrf.private-address');
    assert.deepEqual(calls.map((c) => c[0]), ['http://93.184.216.34/start', 'http://93.184.216.34/next'], 'the internal address was never requested');
    assert.ok(calls.every((c) => c[2] === 'manual'));
    calls.length = 0;
    const res = await watched('http://93.184.216.34/ok');
    assert.equal(await res.text(), 'done');
    calls.length = 0;
    await watched('http://93.184.216.34/post', { method: 'POST', body: 'a=1', headers: { 'content-type': 'text/plain', authorization: 'Bearer t' } });
    assert.deepEqual(calls.map((c) => c[1]), ['POST', 'GET'], 'a 303 turns the request into a GET');
    const manual = await watched('http://93.184.216.34/ok', { redirect: 'manual' });
    assert.equal(manual.status, 301);
    await assert.rejects(watched('http://93.184.216.34/ok', { redirect: 'error' }), /redirect/);
  } finally { wall.close(); }
});

test('wall.fetch(): a client for URLs that come from users', async () => {
  const target = http.createServer((req, res) => {
    if (req.url === '/hello') { res.setHeader('content-type', 'text/plain'); res.setHeader('set-cookie', ['a=1', 'b=2']); res.end('hello'); return; }
    if (req.url === '/echo') { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => res.end(req.method + ':' + b + ':' + (req.headers['x-test'] || ''))); return; }
    if (req.url === '/redirect') { res.writeHead(302, { location: '/hello' }); res.end(); return; }
    if (req.url === '/to-metadata') { res.writeHead(302, { location: 'http://169.254.169.254/latest/' }); res.end(); return; }
    if (req.url === '/loop') { res.writeHead(302, { location: '/loop' }); res.end(); return; }
    if (req.url === '/big') { res.end(Buffer.alloc(200000, 0x61)); return; }
    if (req.url === '/slow') { setTimeout(() => res.end('late'), 1500); return; }
    if (req.url === '/empty') { res.statusCode = 204; res.end(); return; }
    res.statusCode = 404; res.end('nope');
  });
  const port = await listen(target);
  const wall = ironwall({ log: false });
  const base = 'http://127.0.0.1:' + port;
  const local = { allowHosts: ['127.0.0.1'] };
  try {
    await assert.rejects(wall.fetch(base + '/hello'), (e) => e.code === 'IRONWALL_BLOCKED' && e.reason === 'ssrf.private-address', 'loopback is refused by default');
    await assert.rejects(wall.fetch('http://localhost:' + port + '/hello'), (e) => e.reason === 'ssrf.private-address');
    await assert.rejects(wall.fetch('file:///etc/passwd'), (e) => e.reason === 'ssrf.scheme');
    await assert.rejects(wall.fetch('http://user:pw@example.com/'), (e) => e.reason === 'ssrf.embedded-credentials');
    await assert.rejects(wall.fetch('http://169.254.169.254/latest/meta-data/'), (e) => e.reason === 'ssrf.private-address');

    let res = await wall.fetch(base + '/hello', {}, local);
    assert.equal(res.status, 200);
    assert.equal(await res.text(), 'hello');
    assert.equal(res.headers.get('content-type'), 'text/plain');
    assert.deepEqual(res.headers.getSetCookie(), ['a=1', 'b=2']);
    assert.equal(res.url, base + '/hello');
    res = await wall.fetch(base + '/echo', { method: 'POST', body: 'payload', headers: { 'x-test': 'yes' } }, local);
    assert.equal(await res.text(), 'POST:payload:yes');
    res = await wall.fetch(base + '/redirect', {}, local);
    assert.equal(await res.text(), 'hello');
    assert.equal(res.url, base + '/hello');
    res = await wall.fetch(base + '/redirect', { redirect: 'manual' }, local);
    assert.equal(res.status, 302);
    res = await wall.fetch(base + '/empty', {}, local);
    assert.equal(res.status, 204);
    assert.equal(res.body, null);
    await assert.rejects(wall.fetch(base + '/to-metadata', {}, local), (e) => e.reason === 'ssrf.private-address', 'a redirect to an address that is not allowed');
    await assert.rejects(wall.fetch(base + '/loop', {}, local), (e) => e.reason === 'ssrf.too-many-redirects');
    await assert.rejects(wall.fetch(base + '/slow', {}, Object.assign({ timeout: 300 }, local)), (e) => e.code === 'ETIMEDOUT');
    res = await wall.fetch(base + '/big', {}, Object.assign({ maxBytes: 50000 }, local));
    await assert.rejects(res.arrayBuffer(), 'the body is cut off at the size limit');
    res = await wall.fetch(base + '/big', {}, local);
    assert.equal((await res.arrayBuffer()).byteLength, 200000);
  } finally { await close(target); wall.close(); }
});
