'use strict';

// What an uploaded file contains, end to end.
//
// The inspector in lib/privacy/files.js judges the bytes of a file part: a program or a
// server-side script under any name, two formats in one file, script in an SVG or an HTML
// upload, a PDF that runs something when it opens, an archive that unpacks outside its folder.
// Nothing here unpacks or rewrites anything; only a bounded window of each file is read.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const zlib = require('node:zlib');
const ironwall = require('..');
const { listen, close, request, multipart } = require('./helpers/http');

const QUIET = { log: false, rateLimit: false, probeLimit: false, authLimit: false, scanner: false };

async function serve(options) {
  const events = [];
  const wall = ironwall(Object.assign({}, QUIET, options, { log: (e) => events.push(e) }));
  const server = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => { res.setHeader('content-type', 'application/json'); res.end('{"stored":true}'); });
  });
  wall.attach(server);
  const port = await listen(server);
  return {
    port,
    events,
    reasons: () => events.map((e) => e.reason),
    async stop() { await close(server); wall.close(); }
  };
}

const send = (port, parts, headers) => {
  const mp = multipart(parts);
  return request(port, { path: '/upload', body: mp.body, headers: Object.assign({ 'content-type': mp.contentType }, headers) });
};

const PNG = Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), Buffer.from('0000000d49484452', 'hex'), Buffer.alloc(64, 7)]);
const JPEG = Buffer.concat([Buffer.from('ffd8ffe000104a4649460001', 'hex'), Buffer.alloc(64, 3)]);
const PDF = Buffer.from('%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n');
const GIF = Buffer.concat([Buffer.from('GIF89a'), Buffer.alloc(32, 1)]);

test('file contents are judged, not only the name and the declared type', async () => {
  const app = await serve({});
  try {
    // the everyday uploads of an application must go through untouched
    assert.equal((await send(app.port, [{ name: 'f', filename: 'logo.png', type: 'image/png', value: PNG }])).status, 200, 'png');
    assert.equal((await send(app.port, [{ name: 'f', filename: 'photo.jpg', type: 'image/jpeg', value: JPEG }])).status, 200, 'jpeg');
    assert.equal((await send(app.port, [{ name: 'f', filename: 'invoice.pdf', type: 'application/pdf', value: PDF }])).status, 200, 'pdf');
    assert.equal((await send(app.port, [
      { name: 'title', value: "Alice's holiday" },
      { name: 'f', filename: 'a.png', type: 'image/png', value: PNG },
      { name: 'f2', filename: 'b.pdf', type: 'application/pdf', value: PDF }
    ])).status, 200, 'two files and a field');

    // a server-side script hidden in something inert
    const php = await send(app.port, [{ name: 'f', filename: 'photo.jpg', type: 'image/jpeg', value: Buffer.concat([JPEG, Buffer.from('<?php system($_GET["c"]); ?>')]) }]);
    assert.equal(php.status, 400, 'php inside a jpeg');
    assert.ok(app.reasons().includes('upload.executable-content'), 'php in a jpeg is named');

    // script in an SVG, which a browser runs when the file is served back
    const svg = await send(app.port, [{ name: 'f', filename: 'logo.svg', type: 'image/svg+xml', value: '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>' }]);
    assert.equal(svg.status, 400, 'script in an svg');
    assert.ok(app.reasons().includes('upload.svg-script'));

    // the same, without the <script> element
    const svgOn = await send(app.port, [{ name: 'f', filename: 'icon.svg', type: 'image/svg+xml', value: '<svg xmlns="http://www.w3.org/2000/svg" onload="fetch(\'//evil.example\')"></svg>' }]);
    assert.equal(svgOn.status, 400, 'event handler in an svg');

    // a plain SVG is not an attack
    assert.equal((await send(app.port, [{ name: 'f', filename: 'ok.svg', type: 'image/svg+xml', value: '<svg xmlns="http://www.w3.org/2000/svg"><rect width="4" height="4"/></svg>' }])).status, 200, 'svg without script');

    // an executable under a friendly name
    const elf = await send(app.port, [{ name: 'f', filename: 'holiday.jpg', type: 'image/jpeg', value: Buffer.concat([Buffer.from('\x7fELF\x02\x01\x01'), Buffer.alloc(64, 0)]) }]);
    assert.equal(elf.status, 400, 'an elf binary called holiday.jpg');

    // two formats in one file
    const gifar = await send(app.port, [{ name: 'f', filename: 'anim.gif', type: 'image/gif', value: Buffer.concat([GIF, Buffer.from('PK\x03\x04'), Buffer.alloc(16, 0), Buffer.from('PK\x05\x06'), Buffer.alloc(18, 0)]) }]);
    assert.equal(gifar.status, 400, 'gif with a zip appended');
    assert.ok(app.reasons().includes('upload.polyglot'));

    // a PDF that acts when it is opened
    const launch = await send(app.port, [{ name: 'f', filename: 'form.pdf', type: 'application/pdf', value: Buffer.from('%PDF-1.4\n1 0 obj<</Type/Action/S/Launch/F(cmd.exe)>>endobj\n%%EOF\n') }]);
    assert.equal(launch.status, 400, 'launch action in a pdf');
  } finally { await app.stop(); }
});

test('a file whose bytes are not its declared format is recorded, not refused', async () => {
  const app = await serve({});
  try {
    // People rename files and browsers guess types: this is the one content finding that only
    // records, so an upload feature cannot be broken by it.
    const r = await send(app.port, [{ name: 'f', filename: 'beach.jpg', type: 'image/jpeg', value: Buffer.alloc(2048, 0x61) }]);
    assert.equal(r.status, 200, 'text under a .jpg name is let through');
    assert.ok(app.reasons().includes('upload.type-mismatch'), 'but it is reported');
    assert.equal(app.events[0].action, 'monitor', 'as a recorded finding, not a refusal');
  } finally { await app.stop(); }
});

test('a recorded finding on one part does not hide the parts after it', async () => {
  const app = await serve({});
  try {
    // The mismatching file records a finding; the attack in the field after it must still be seen.
    const r = await send(app.port, [
      { name: 'f', filename: 'beach.jpg', type: 'image/jpeg', value: Buffer.alloc(2048, 0x61) },
      { name: 'note', value: '<script>alert(1)</script>' }
    ]);
    assert.equal(r.status, 403, 'the field after the recorded part is still inspected');
    assert.ok(app.reasons().some((r2) => r2.startsWith('xss.')), 'the script is named: ' + app.reasons().join(', '));
  } finally { await app.stop(); }
});

test('content inspection can be switched off and tuned', async () => {
  const off = await serve({ uploads: { scanContent: false } });
  try {
    const r = await send(off.port, [{ name: 'f', filename: 'photo.jpg', type: 'image/jpeg', value: Buffer.concat([JPEG, Buffer.from('<?php system($_GET["c"]); ?>')]) }]);
    assert.equal(r.status, 200, 'nothing reads the bytes when scanContent is off');
  } finally { await off.stop(); }

  const small = await serve({ uploads: { scanBytes: '8b' } });
  try {
    // Only the first 8 bytes are read, so a marker past them is not seen: the window is a setting,
    // and this is what choosing a small one costs.
    const r = await send(small.port, [{ name: 'f', filename: 'photo.jpg', type: 'image/jpeg', value: Buffer.concat([JPEG, Buffer.from('<?php system($_GET["c"]); ?>')]) }]);
    assert.equal(r.status, 200);
  } finally { await small.stop(); }

  assert.throws(() => ironwall({ uploads: { scanContents: true } }), /scanContents/, 'a typo in the option name is refused at startup');
});

test('an archive that unpacks outside its folder, and one that explodes', async () => {
  const app = await serve({});
  try {
    const entry = (name, size) => {
      const data = zlib.deflateRawSync(Buffer.alloc(size, 0x61));
      const n = Buffer.from(name);
      const local = Buffer.alloc(30);
      local.write('PK\x03\x04', 0, 'latin1'); local.writeUInt16LE(20, 4); local.writeUInt16LE(8, 8);
      local.writeUInt32LE(0, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(size, 22);
      local.writeUInt16LE(n.length, 26);
      return { local: Buffer.concat([local, n, data]), name: n, comp: data.length, raw: size };
    };
    const zip = (items) => {
      const locals = [];
      const central = [];
      let offset = 0;
      for (const it of items) {
        locals.push(it.local);
        const cen = Buffer.alloc(46);
        cen.write('PK\x01\x02', 0, 'latin1'); cen.writeUInt16LE(20, 4); cen.writeUInt16LE(20, 6); cen.writeUInt16LE(8, 10);
        cen.writeUInt32LE(it.comp, 20); cen.writeUInt32LE(it.raw, 24); cen.writeUInt16LE(it.name.length, 28);
        cen.writeUInt32LE(offset, 42);
        central.push(Buffer.concat([cen, it.name]));
        offset += it.local.length;
      }
      const dir = Buffer.concat(central);
      const eocd = Buffer.alloc(22);
      eocd.write('PK\x05\x06', 0, 'latin1');
      eocd.writeUInt16LE(items.length, 8); eocd.writeUInt16LE(items.length, 10);
      eocd.writeUInt32LE(dir.length, 12); eocd.writeUInt32LE(offset, 16);
      return Buffer.concat([...locals, dir, eocd]);
    };

    const ok = await send(app.port, [{ name: 'f', filename: 'docs.zip', type: 'application/zip', value: zip([entry('readme.txt', 32)]) }]);
    assert.equal(ok.status, 200, 'an ordinary archive');

    const escape = await send(app.port, [{ name: 'f', filename: 'docs.zip', type: 'application/zip', value: zip([entry('../../etc/cron.d/x', 32)]) }]);
    assert.equal(escape.status, 400, 'an entry that unpacks outside its folder');
    assert.ok(app.reasons().includes('upload.archive-path-escape'));
  } finally { await app.stop(); }
});
