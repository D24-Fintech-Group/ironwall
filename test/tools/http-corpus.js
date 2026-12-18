'use strict';
// Usage: node test/tools/http-corpus.js [sensitivity] [corpus-prefix] [--strict]   (--strict: exit 1 on any wrong result)
// Sends both corpora through a real HTTP server protected by ironwall and prints what happened.

const http = require('http');
const ironwall = require('../..');
const { load } = require('../helpers/corpus');
const { listen, close, echo } = require('../helpers/http');
const { drive } = require('../helpers/drive');
const { LOC_NAMES } = require('../../lib/loc');

(async () => {
  const positional = process.argv.slice(2).filter((a) => !a.startsWith('--'));
  const sensitivity = positional[0] || 'strict';
  const prefix = positional[1] || '';
  const wall = ironwall({ sensitivity, log: false, rateLimit: false, probeLimit: false, authLimit: false });
  const server = http.createServer(echo);
  wall.attach(server);
  const port = await listen(server);
  for (const [file, expectBlocked] of [[prefix + 'attacks.txt', true], [prefix + 'benign.txt', false]]) {
    const items = load(file);
    let total = 0; let blocked = 0; let skipped = 0;
    const wrong = [];
    for (const item of items) {
      for (const loc of item.locs) {
        const r = await drive(port, item.value, loc);
        if (!r.sent) { skipped++; continue; }
        total++;
        const isBlocked = r.status !== 200;
        if (isBlocked) blocked++;
        if (isBlocked !== expectBlocked) wrong.push(file + ':' + item.line + ' [' + LOC_NAMES[loc] + '] ' + r.status + ' ' + JSON.stringify(item.value).slice(0, 110));
      }
    }
    console.log(file + ': ' + blocked + '/' + total + ' blocked' + (skipped ? ' (' + skipped + ' not expressible over HTTP)' : ''));
    for (const w of wrong.slice(0, 60)) console.log('   ' + (expectBlocked ? 'MISSED ' : 'FALSE POSITIVE ') + w);
    if (wrong.length > 60) console.log('   ... and ' + (wrong.length - 60) + ' more');
    if (wrong.length > 0 && process.argv.includes('--strict')) process.exitCode = 1;
  }
  await close(server); wall.close();
})().catch((e) => { console.error(e); process.exit(1); });
