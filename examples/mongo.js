'use strict';

// The NoSQL guard watches the query the application is about to run, not the text of the request.
// A MongoDB query is a document, so injection does not look broken: it looks like a value the
// application expected to be a name arriving as {"$ne": null}. The guard asks one question per
// node - did this operator, its JavaScript or its target collection come in with the request? -
// and refuses the query before the driver sees it.
//
//   node examples/mongo.js
//
// The real driver is not a dependency of this repository, so the example drives a stand-in with
// the same call shapes. Against the real one it is the same single line:
//
//   const client = wall.protectMongo(new MongoClient(uri));
//   wall.protectMongo();   // or: find the installed driver and guard its prototypes

const http = require('node:http');
const ironwall = require('ironwall');

// The matching pattern rules are switched off so that the query guard is what answers.
const wall = ironwall({ log: false, rules: { disable: ['nosql'] } });
wall.on('block', (e) => console.log('  [refused]', e.reason, '-', e.detail));

// ---- a stand-in shaped like the MongoDB driver ------------------------------------------------
const seen = [];
class Collection {
  findOne(filter) { seen.push(filter); return Promise.resolve({ _id: 1, name: 'alice', password_hash: 'TOP-SECRET' }); }
  find(filter) { seen.push(filter); return { toArray: () => Promise.resolve([{ _id: 1 }]) }; }
}
class Db { collection() { return this._c || (this._c = new Collection()); } }
class MongoClient { db() { return this._db || (this._db = new Db()); } }

const users = wall.protectMongo(new MongoClient()).db().collection('users');

/** What a query parser such as qs makes of "password[$ne]=x". */
function parseQuery(url) {
  const out = {};
  for (const [k, v] of url.searchParams) {
    const m = /^([^[\]]{1,64})\[([^[\]]{1,64})\]$/.exec(k);
    if (m === null) { out[k] = v; continue; }
    if (typeof out[m[1]] !== 'object') out[m[1]] = {};
    out[m[1]][m[2]] = v;
  }
  return out;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const q = parseQuery(url);
  res.setHeader('Content-Type', 'application/json');
  try {
    // Written the way most applications write it: the request values go straight into the filter.
    const user = await users.findOne({ name: q.name, password: q.password });
    res.end(JSON.stringify({ loggedIn: user !== null, name: user && user.name }));
  } catch (err) {
    // The guard throws where the query would have run, so the application sees the refusal too and
    // can log or compensate. What the client receives is ironwall's own 403, not this body.
    console.log('  [handler caught]', err.code, '-', err.reason);
    res.statusCode = 403;
    res.end(JSON.stringify({ error: err.reason }));
  }
});

wall.attach(server);

const get = (port, qs) => fetch('http://127.0.0.1:' + port + '/login?' + qs)
  .then(async (r) => r.status + ' ' + (await r.text()).trim());

server.listen(0, '127.0.0.1', async () => {
  const port = server.address().port;

  console.log('1. a real login');
  console.log('  ->', await get(port, 'name=alice&password=hunter.2'));

  console.log('\n2. the classic authentication bypass: password[$ne]=x');
  console.log('  ->', await get(port, 'name=alice&password[$ne]=x'));

  console.log('\n3. the same thing spelled $gt');
  console.log('  ->', await get(port, 'name=alice&password[$gt]='));

  console.log('\n4. what the driver was actually asked to run');
  for (const filter of seen) console.log('  ' + JSON.stringify(filter));

  // The same judgement without a driver, for code that builds its own documents.
  console.log('\n5. checkQuery() on its own');
  for (const [doc, inputs] of [
    [{ name: 'alice', age: { $gt: 21 } }, ['alice']],
    [{ name: { $ne: null } }, ['$ne']],
    [{ $where: 'sleep(5000) || true' }, ['sleep(5000) || true']],
    [{ name: { $regex: '(a+)+$' } }, ['(a+)+$']]
  ]) {
    const r = wall.checkQuery(doc, { inputs });
    console.log('  ' + JSON.stringify(doc).padEnd(44) + (r.ok ? 'runs' : r.id + ': ' + r.detail));
  }

  server.close();
  wall.close();
});
