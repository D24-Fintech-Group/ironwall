'use strict';

// Raw SQL built from strings, guarded without rewriting it.
// Uses the SQLite driver that ships with Node.js (22.5 or later), so it runs without installing anything.
//
//   node examples/raw-sql.js
//   curl "http://localhost:3000/users?name=alice"                          -> one row
//   curl "http://localhost:3000/users?name=o'brien"                        -> refused: the quote changes the query
//   curl "http://localhost:3000/users?name=x'%20OR%20'1'='1"               -> 403, nothing leaked
//   curl "http://localhost:3000/safe?name=o'brien"                         -> one row: a bound parameter is data
//
// The pattern rules for SQL are switched off below to show that the guard works on its own.
// In real use leave them on: the two layers catch different things.

const http = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const ironwall = require('ironwall');

const wall = ironwall({ rules: { disable: ['sqli'] } });

const db = new DatabaseSync(':memory:');
db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)");
db.exec("INSERT INTO users (name, email) VALUES ('alice', 'alice@example.com'), ('bob', 'bob@example.com'), ('o''brien', 'ob@example.com')");

// One line. With a pool from "pg" or "mysql2" it is the same: wall.protectDb(pool).
wall.protectDb(db);

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const name = url.searchParams.get('name') || '';
  res.setHeader('Content-Type', 'application/json');

  if (url.pathname === '/users') {
    // The classic mistake. The guard refuses this query whenever `name` changes its structure;
    // the request is then answered with 403 and the address earns strikes.
    const rows = db.prepare("SELECT id, name FROM users WHERE name = '" + name + "'").all();
    return res.end(JSON.stringify(rows));
  }
  if (url.pathname === '/safe') {
    // The right way. Values passed as parameters are never a problem, whatever they contain.
    const rows = db.prepare('SELECT id, name FROM users WHERE name = ?').all(name);
    return res.end(JSON.stringify(rows));
  }
  res.end('{"try":"/users?name=alice"}');
});

wall.attach(server);
wall.on('block', (e) => console.log('refused:', e.reason, '-', e.detail));

server.listen(Number(process.env.PORT) || 3000, () => console.log('listening on http://localhost:' + server.address().port));
