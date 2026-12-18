'use strict';

// The runtime guards watch what the code is about to do with request input. They come with the
// firewall, so create it at start-up, before the modules that use child_process or fs are loaded.
//
//   node examples/runtime-guards.js
//   curl "http://localhost:3000/ping?host=example.com"                     -> runs
//   curl "http://localhost:3000/ping?host=example.com;id"                  -> 403: the value extends the command
//   curl "http://localhost:3000/file?name=notes.txt"                       -> the file
//   curl "http://localhost:3000/file?name=..%2F..%2Fetc%2Fpasswd"          -> 403: the value leaves the directory
//   curl "http://localhost:3000/fetch?url=http://169.254.169.254/latest/"  -> 403: internal destination
//
// The matching pattern rules are switched off here so that the guards are what answers.

const ironwall = require('ironwall');

// Creating the firewall wraps child_process, fs, http, https and global fetch: there is nothing
// to install. wall.protectShell({ allow: ['git'] }), wall.protectFs({ roots: [...] }) and
// wall.protectOutbound({ mode: 'all' }) pass options to the same guards, and `runtime: false`
// (or `runtime: { fs: false }`) leaves a sink alone.
const wall = ironwall({ rules: { disable: ['cmdi', 'trav', 'lfi', 'ssrf'] }, scanner: false });

const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execSync } = require('node:child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ironwall-example-'));
fs.writeFileSync(path.join(dir, 'notes.txt'), 'some notes\n');

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname === '/ping') {
      // Building a command line from input: refused when the input adds a second command or an option.
      return res.end(execSync('echo pinging ' + url.searchParams.get('host')));
    }
    if (url.pathname === '/file') {
      // Joining a path with input: refused when the result leaves the directory.
      return res.end(fs.readFileSync(path.join(dir, url.searchParams.get('name'))));
    }
    if (url.pathname === '/file-strict') {
      // The explicit form for your own code: throws unless the path stays inside `dir`.
      return res.end(fs.readFileSync(wall.safePath(dir, url.searchParams.get('name'))));
    }
    if (url.pathname === '/fetch') {
      // Fetching a URL a user supplied: public destinations only, redirects checked, address pinned.
      const upstream = await wall.fetch(url.searchParams.get('url'), {}, { timeout: 3000, maxBytes: 100000 });
      return res.end('fetched, status ' + upstream.status + '\n');
    }
    res.end('try /ping?host=example.com\n');
  } catch (err) {
    // Nothing special is needed for refusals: whatever this handler answers, or if it does not
    // answer at all, the client gets ironwall's 403. Other errors are the application's to handle.
    if (err.code === 'IRONWALL_BLOCKED') return;
    res.statusCode = 500;
    res.end('error\n');
  }
});

wall.attach(server);
wall.on('block', (e) => console.log('refused:', e.reason, '-', e.detail));
server.listen(Number(process.env.PORT) || 3000, () => console.log('listening on http://localhost:' + server.address().port));
