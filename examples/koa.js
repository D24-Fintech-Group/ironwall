'use strict';

// Koa.
//   npm install koa
//   node examples/koa.js

const Koa = require('koa');
const ironwall = require('ironwall');

const app = new Koa();
const wall = ironwall();

app.use(wall.koa()); // first

app.use(async (ctx) => {
  ctx.body = { hello: 'world', query: ctx.query };
});

const server = app.listen(Number(process.env.PORT) || 3000, () => console.log('listening on', server.address().port));
wall.attach(server); // optional: WebSocket upgrades, connection limits, timeouts
