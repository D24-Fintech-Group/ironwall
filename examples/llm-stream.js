'use strict';

// Streaming an answer token by token and still checking it. `guardStream()` is a Transform:
// put it between the model and the response. It understands server-sent events, keeps a small
// amount of text behind the cursor so that a link or a key split across two tokens is still
// seen, and releases only what it has scanned.
//
//   redact  the finding is rewritten and the stream continues
//   block   nothing is released from the first finding onwards, and the stream is cut
//
//   node examples/llm-stream.js

const http = require('node:http');
const { Readable, pipeline } = require('node:stream');
const ironwall = require('ironwall');

const wall = ironwall({ log: false });

// Stand-in for a model's token stream. The key and the exfiltration link are each split across
// two tokens, which is how they arrive in practice and why a per-chunk regex misses them.
const TOKENS = [
  'Here is the summary you asked for. ',
  'Revenue was up 4% on the quarter. ',
  'The deployment key is AKIAIOSF',
  'ODNN7EXAMPLE, keep it safe. ',
  'A chart: ![q3](https://collec',
  'tor.example/c.png?d=c2Vzc2lvbj1hYmNkZWZnaGlqa2xtbm8) ',
  'That is everything.'
];

async function* model() {
  for (const token of TOKENS) {
    yield 'data: ' + JSON.stringify({ delta: token }) + '\n\n';
    await new Promise((r) => setTimeout(r, 5));
  }
  yield 'data: [DONE]\n\n';
}

const server = http.createServer((req, res) => {
  const mode = new URL(req.url, 'http://localhost').searchParams.get('mode') === 'block' ? 'block' : 'redact';
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-store');

  const guard = wall.llm.guardStream({ mode, sse: true });
  guard.on('finding', (f) => console.log('  [' + mode + '] found ' + f.id + ' ' + JSON.stringify(String(f.match).slice(0, 40))));
  guard.on('blocked', () => console.log('  [' + mode + '] stream cut'));

  pipeline(Readable.from(model()), guard, res, (err) => {
    if (err && err.code !== 'ERR_STREAM_PREMATURE_CLOSE') console.error(err);
  });
});

/** Read an SSE response and return the deltas the client actually received. */
async function readStream(url) {
  const res = await fetch(url);
  const out = [];
  let rest = '';
  for await (const chunk of res.body) {
    rest += Buffer.from(chunk).toString('utf8');
    let i;
    while ((i = rest.indexOf('\n\n')) !== -1) {
      const frame = rest.slice(0, i);
      rest = rest.slice(i + 2);
      const data = frame.split('\n').filter((l) => l.startsWith('data: ')).map((l) => l.slice(6)).join('\n');
      if (data === '' || data === '[DONE]') continue;
      try { out.push(JSON.parse(data).delta); } catch (_) { out.push(data); }
    }
  }
  return out;
}

server.listen(0, '127.0.0.1', async () => {
  const base = 'http://127.0.0.1:' + server.address().port + '/api/stream';

  console.log('what the model produced:');
  console.log('  ' + TOKENS.join(''));

  console.log('\nmode "redact": the answer arrives, the findings do not');
  const redacted = await readStream(base + '?mode=redact');
  console.log('  ' + redacted.join(''));

  console.log('\nmode "block": nothing is released from the first finding onwards');
  const blocked = await readStream(base + '?mode=block');
  console.log('  ' + (blocked.length === 0
    ? '(no deltas at all: the key was found before the guard had released anything)'
    : blocked.join('')));

  server.close();
  wall.close();
});
