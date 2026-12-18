'use strict';

// Express: ironwall first, then the body parsers, then the routes.
//   npm install express
//   node examples/express.js

const express = require('express');
const ironwall = require('ironwall');

const app = express();

const wall = ironwall({
  routes: [
    { path: '/admin', sensitivity: 'paranoid', rateLimit: { window: '1m', max: 30 } },
    { path: '/api/posts', allowHtml: true },                  // a rich-text editor posts HTML here
    { path: '/api/profile', denyKeys: ['role', 'isAdmin'] },  // fields a user must never set
    { path: '/health', skip: true }
  ]
});

app.use(wall);                                  // before anything reads the body
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

app.get('/', (req, res) => res.send('hello'));
app.get('/health', (req, res) => res.send('ok'));
app.post('/api/posts', (req, res) => res.json({ saved: true, length: String(req.body.html || '').length }));
app.post('/api/profile', (req, res) => res.json({ saved: true }));

app.post('/login', (req, res) => {
  // Answer failed sign-ins with 401: ironwall counts them per address and per account name.
  if (req.body.password !== 'correct horse battery staple') return res.status(401).json({ error: 'invalid credentials' });
  res.json({ ok: true });
});

const server = app.listen(Number(process.env.PORT) || 3000, () => console.log('listening on', server.address().port));

// Optional but recommended: also guard what a middleware cannot see.
wall.attach(server);
